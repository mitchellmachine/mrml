use super::{KvmError, MemoryObjectId, PAGE_SIZE, RegisteredImage};

type Workload<'a> = (MemoryObjectId, u64, &'a [u8]);

struct PreparedCopy<C> {
    image: RegisteredImage,
    original: C,
}

impl<C> PreparedCopy<C> {
    fn refuse(mut self) -> C {
        for page in self.image._pages.iter_mut() {
            mrml_crypto::erase_secret_bytes(&mut page.0);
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
    extent: usize,
    select: &impl Fn(&C) -> Workload<'_>,
) -> Result<PreparedCopy<C>, (KvmError, C)> {
    let (selected, pages, bytes) = select(&original);
    let Ok(pages) = usize::try_from(pages) else {
        return Err((KvmError::InvalidMapping, original));
    };
    if selected != requested
        || bytes.is_empty()
        || bytes.len() != extent
        || pages.checked_mul(PAGE_SIZE as usize) != Some(extent)
    {
        return Err((KvmError::InvalidMapping, original));
    }
    match RegisteredImage::copy_workload(bytes, pages) {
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
    let extent = bytes.len();
    let Err((KvmError::InvalidMapping, original)) = prepare(original, peer, extent, &select) else {
        panic!("accepted the peer staging object");
    };
    let wrong_extent = extent
        .checked_sub(PAGE_SIZE as usize)
        .expect("the fixture workload must cover at least one page");
    let Err((KvmError::InvalidMapping, original)) =
        prepare(original, selected, wrong_extent, &select)
    else {
        panic!("accepted a different extent");
    };
    let Ok(prepared) = prepare(original, selected, extent, &select) else {
        panic!("refused the exact stopped Network reservation");
    };

    let (_, _, staging) = select(&prepared.original);
    let pages = prepared.image._pages.as_ref();
    let copied = pages.as_ptr_range();
    let staged = staging.as_ptr_range();
    let disjoint =
        staged.end.addr() <= copied.start.addr() || copied.end.addr() <= staged.start.addr();
    assert!(disjoint);
    assert_eq!(core::mem::size_of_val(pages), extent);
    assert!(
        pages
            .iter()
            .zip(staging.chunks_exact(PAGE_SIZE as usize))
            .all(|(page, original)| page.0 == original)
    );
    prepared.refuse()
}
