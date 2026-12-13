use super::{
    KvmError, MemoryObjectId, PAGE_SIZE, RegisteredImage, SlotZeroWorkload, copy_slot_zero_pair,
};

type Workload<'a> = (MemoryObjectId, u64, &'a [u8]);

struct PreparedCopy<C> {
    image: RegisteredImage,
    original: C,
}

impl<C> PreparedCopy<C> {
    fn refuse(mut self) -> C {
        self.image.erase();
        assert!(
            self.image
                ._pages
                .iter()
                .all(|page| page.0.iter().all(|&byte| byte == 0))
        );
        let Self { image, original } = self;
        drop(image);
        original
    }
}

/// Run the allocation and rollback used by paired preparation with synthetic
/// bytes and a deterministic budget for private scratch.
pub fn check_slot_zero_pair_refusal() {
    const PAGES: usize = 3;
    let sources = [[0x39; PAGES * PAGE_SIZE as usize], [0xc5; PAGES * PAGE_SIZE as usize]];
    let slot = PAGE_SIZE..(1 + PAGES as u64) * PAGE_SIZE;
    let check_copy = |image: &RegisteredImage, source: &[u8]| {
        assert_eq!(image._pages.len(), PAGES);
        for (page, expected) in image._pages.iter().zip(source.chunks_exact(PAGE_SIZE as usize)) {
            assert_eq!(page.0, expected);
        }
    };
    let invalid_slot = PAGE_SIZE..slot.end - 1;
    let preflight = copy_slot_zero_pair(
        [
            SlotZeroWorkload::validate(&sources[0], PAGES as u64, &slot),
            SlotZeroWorkload::validate(&sources[1], PAGES as u64, &invalid_slot),
        ],
        |_| panic!("preflight refusal allocated scratch"),
        |_| panic!("preflight refusal had scratch to erase"),
    );
    assert!(matches!(preflight, Err(KvmError::InvalidMapping)));

    for refuse in [None, Some(1), Some(2)] {
        let inputs = sources
            .each_ref()
            .map(|bytes| SlotZeroWorkload::validate(bytes, PAGES as u64, &slot));
        let mut attempts = 0;
        let mut copies = 0;
        let mut scrubs = 0;
        let result = copy_slot_zero_pair(
            inputs,
            |workload| {
                let image = workload.copy_with(|pages| {
                    assert_eq!(pages, PAGES);
                    attempts += 1;
                    if refuse == Some(attempts) {
                        return Err(KvmError::MemoryOverflow);
                    }
                    RegisteredImage::allocate_pages(pages)
                })?;
                check_copy(&image, &sources[copies]);
                copies += 1;
                Ok(image)
            },
            |image| {
                assert_eq!(image._pages.len(), PAGES);
                for page in image._pages.iter() {
                    assert!(page.0.iter().all(|&byte| byte == 0));
                }
                scrubs += 1;
            },
        );
        if let Some(attempt) = refuse {
            assert!(matches!(result, Err(KvmError::MemoryOverflow)));
            assert_eq!(attempts, attempt);
            assert_eq!(copies, attempt - 1);
            assert_eq!(scrubs, attempt - 1);
        } else {
            let [first, second] = result.unwrap();
            check_copy(&first, &sources[0]);
            check_copy(&second, &sources[1]);
            assert_eq!(attempts, 2);
            assert_eq!(copies, 2);
            assert_eq!(scrubs, 0);
        }
    }
}

fn prepare<C>(
    original: C,
    requested: MemoryObjectId,
    slot: &core::ops::Range<u64>,
    select: &impl Fn(&C) -> Workload<'_>,
) -> Result<PreparedCopy<C>, (KvmError, C)> {
    let (selected, pages, bytes) = select(&original);
    if selected != requested {
        return Err((KvmError::InvalidMapping, original));
    }
    match SlotZeroWorkload::validate(bytes, pages, slot).and_then(SlotZeroWorkload::copy) {
        Ok(image) => Ok(PreparedCopy { image, original }),
        Err(error) => Err((error, original)),
    }
}

/// Used by the explicit Config fixture harness. This only exercises host
/// memory and returns the original guard after scrubbing its private copy.
pub fn check_registered_image_refusal<C>(
    original: C,
    peer: MemoryObjectId,
    select: impl Fn(&C) -> Workload<'_>,
) -> C {
    let (selected, _, bytes) = select(&original);
    let extent = u64::try_from(bytes.len()).expect("fixture extent must fit");
    let end = PAGE_SIZE
        .checked_add(extent)
        .expect("fixture slot must fit");
    let slot = PAGE_SIZE..end;
    let Err((KvmError::InvalidMapping, original)) = prepare(original, peer, &slot, &select) else {
        panic!("accepted the peer staging object");
    };
    let Err((KvmError::InvalidMapping, original)) =
        prepare(original, selected, &(PAGE_SIZE..extent), &select)
    else {
        panic!("accepted a different extent");
    };
    let Err((KvmError::InvalidMapping, original)) =
        prepare(original, selected, &(0..extent), &select)
    else {
        panic!("accepted the same extent at a different slot-zero base");
    };
    let Err((KvmError::InvalidMapping, original)) =
        prepare(original, selected, &slot, &|owner| {
            let (object, pages, bytes) = select(owner);
            let (_, short) = bytes
                .split_last()
                .expect("fixture workload must contain bytes");
            (object, pages, short)
        })
    else {
        panic!("accepted a staged image whose byte count only rounds to the slot extent");
    };
    let Ok(prepared) = prepare(original, selected, &slot, &select) else {
        panic!("refused the exact stopped Network reservation");
    };

    let (_, _, staging) = select(&prepared.original);
    let pages = prepared.image._pages.as_ref();
    let copied = pages.as_ptr_range();
    let staged = staging.as_ptr_range();
    let disjoint =
        staged.end.addr() <= copied.start.addr() || copied.end.addr() <= staged.start.addr();
    assert!(disjoint);
    assert_eq!(core::mem::size_of_val(pages), staging.len());
    assert!(
        pages
            .iter()
            .zip(staging.chunks_exact(PAGE_SIZE as usize))
            .all(|(page, original)| page.0 == original)
    );
    prepared.refuse()
}
