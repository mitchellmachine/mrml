use super::{KvmError, MemoryObjectId, PAGE_SIZE, RegisteredImage, SlotZeroWorkload};

type Workload<'a> = (MemoryObjectId, u64, &'a [u8]);

struct PreparedCopy<C> {
    image: RegisteredImage,
    original: C,
}

impl<C> PreparedCopy<C> {
    fn refuse(mut self) -> C {
        for page in self.image._pages.iter_mut() {
            page.erase();
        }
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
