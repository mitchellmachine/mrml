// Unsigned hosted format experiment. A decoded value confers no authority.

const SLOTS: [&[u8; 10]; 2] = [b"KERNEL.mrp", b"SYSTEM.mrs"];
const BYTES: usize = 248;
const MAGIC: &[u8; 8] = b"MRMLGFSB";

#[derive(Debug, PartialEq, Eq)]
struct RootFile {
    object: u64,
    metadata_generation: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct UntrustedBootSource {
    release_digest: [u8; 64],
    image_length: u64,
    image_digest: [u8; 64],
    volume: [u8; 16],
    generation: u64,
    root_block: u64,
    files: [RootFile; 2],
}

impl UntrustedBootSource {
    fn valid(&self) -> bool {
        self.release_digest != [0; 64]
            && self.image_length != 0
            && self.image_digest != [0; 64]
            && self.volume != [0; 16]
            && self.generation != 0
            && self.root_block != 0
            && self.files[0].object != self.files[1].object
            && self.files.iter().all(|file| {
                file.object != 0
                    && (1..=self.generation).contains(&file.metadata_generation)
            })
    }

    fn encode(&self) -> Option<[u8; BYTES]> {
        if !self.valid() {
            return None;
        }
        let mut bytes = [0; BYTES];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
        bytes[16..80].copy_from_slice(&self.release_digest);
        bytes[80..88].copy_from_slice(&self.image_length.to_le_bytes());
        bytes[88..152].copy_from_slice(&self.image_digest);
        bytes[152..168].copy_from_slice(&self.volume);
        bytes[168..176].copy_from_slice(&self.generation.to_le_bytes());
        bytes[176..184].copy_from_slice(&self.root_block.to_le_bytes());
        for ((slot, name), file) in bytes[184..].chunks_exact_mut(32).zip(SLOTS).zip(&self.files) {
            slot[..10].copy_from_slice(name);
            slot[10] = 1; // File in this prototype's record schema.
            slot[16..24].copy_from_slice(&file.object.to_le_bytes());
            slot[24..32].copy_from_slice(&file.metadata_generation.to_le_bytes());
        }
        Some(bytes)
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; BYTES] = bytes.try_into().ok()?;
        if &bytes[..8] != MAGIC || bytes[8..16] != [1, 0, 0, 0, 0, 0, 0, 0] {
            return None;
        }
        let number = |field: &[u8]| u64::from_le_bytes(field.try_into().expect("fixed-width field"));
        let file = |slot: &[u8], name: &[u8; 10]| {
            if &slot[..10] != name || slot[10..16] != [1, 0, 0, 0, 0, 0] {
                return None;
            }
            Some(RootFile {
                object: number(&slot[16..24]),
                metadata_generation: number(&slot[24..32]),
            })
        };
        let record = Self {
            release_digest: bytes[16..80].try_into().ok()?,
            image_length: number(&bytes[80..88]),
            image_digest: bytes[88..152].try_into().ok()?,
            volume: bytes[152..168].try_into().ok()?,
            generation: number(&bytes[168..176]),
            root_block: number(&bytes[176..184]),
            files: [file(&bytes[184..216], SLOTS[0])?, file(&bytes[216..], SLOTS[1])?],
        };
        record.valid().then_some(record)
    }
}

#[test]
fn unsigned_gigafs_record_round_trips_and_rejects_inconsistent_bindings() {
    let hex = |value: &str| {
        core::array::from_fn(|i| u8::from_str_radix(&value[2 * i..2 * i + 2], 16).unwrap())
    };
    // Public multi-extent fixture and SYSTEM.mrs SHA3-512 receipts.
    let fixture = UntrustedBootSource {
        release_digest: hex("0e93d916a5a1a48991bff29ef93b8304c7325d592f022f8d9c630c0fa555f0e3fd81383d2be5324dfb3c0b4d2a0ac6b7fc99727d250f8426f50d5c24789d88b9"),
        image_length: 2_494_464,
        image_digest: hex("e52b3de8ac26d677f425f18fbf60d626fe8fa4706d24c0e19a88f55de8b7332c9d3187ad542bfc6eb6ac03694b097282e3048dd5b3c18b42b38dfe654f0f11d6"),
        volume: [7; 16],
        generation: 5,
        root_block: 1,
        files: [
            RootFile { object: 7, metadata_generation: 3 },
            RootFile { object: 8, metadata_generation: 3 },
        ],
    };
    let bytes = fixture.encode().unwrap();
    let parsed = UntrustedBootSource::parse(&bytes).unwrap();
    assert_eq!(parsed, fixture);
    assert_eq!(parsed.encode().unwrap(), bytes);
    assert!(UntrustedBootSource::parse(&bytes[..BYTES - 1]).is_none());

    let mut bad = bytes;
    bad[216..226].copy_from_slice(b"KERNEL.mrp");
    assert!(UntrustedBootSource::parse(&bad).is_none());
    bad = bytes;
    bad[232..240].copy_from_slice(&7u64.to_le_bytes());
    assert!(UntrustedBootSource::parse(&bad).is_none());
    bad = bytes;
    bad[240..248].copy_from_slice(&6u64.to_le_bytes());
    assert!(UntrustedBootSource::parse(&bad).is_none());
}
