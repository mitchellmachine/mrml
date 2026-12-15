//! Exercise the bounded range reader over a supplied synthetic image only.

use std::{
    env, fs::{self, File},
    io::{self, Cursor, Read, Seek, SeekFrom},
    path::Path,
};

use mrml_storage::{GigaFsImageReadError, GigaFsImageReader, GigaFsReadAt, GigaFsReadAtError};

const BLOCK: u64 = 4096;
const EXTENT: u64 = 5 * BLOCK;
const SENTINEL: [u8; 4] = [0x5a; 4];

struct FixtureSource<R> {
    inner: R,
    reads: usize,
}

impl<R: Read + Seek> GigaFsReadAt for FixtureSource<R> {
    type Error = io::ErrorKind;

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, Self::Error> {
        self.reads += 1;
        if offset == 2 * BLOCK {
            return Err(io::ErrorKind::Other);
        }
        self.inner.seek(SeekFrom::Start(offset)).map_err(|error| error.kind())?;
        // At this fixture offset, pass a shorter slice to both backing readers.
        let output = if offset == BLOCK { &mut output[..1] } else { output };
        self.inner.read(output).map_err(|error| error.kind())
    }
}

fn verify<R: Read + Seek>(inner: R, bytes: &[u8]) {
    let mut source = FixtureSource { inner, reads: 0 };
    let mut reader = GigaFsImageReader::new(&mut source, EXTENT).unwrap();
    let mut scratch = [0; 8];
    let mut output = SENTINEL;

    for offset in [EXTENT - 1, u64::MAX] {
        assert_eq!(
            reader.read_range_exact(offset, &mut scratch, &mut output),
            Err(GigaFsReadAtError::Image(GigaFsImageReadError::InvalidExtent))
        );
    }
    assert_eq!(
        reader.read_range_exact(BLOCK - 2, &mut scratch[..3], &mut output),
        Err(GigaFsReadAtError::Image(GigaFsImageReadError::WrongBufferLength))
    );
    assert_eq!(output, SENTINEL);
    reader.read_range_exact(EXTENT, &mut [], &mut []).unwrap();

    assert_eq!(
        reader.read_range_exact(BLOCK, &mut scratch, &mut output),
        Err(GigaFsReadAtError::ShortRead { expected: 4, actual: 1 })
    );
    assert_eq!(output, SENTINEL);
    assert_eq!(
        reader.read_range_exact(2 * BLOCK, &mut scratch, &mut output),
        Err(GigaFsReadAtError::Source(io::ErrorKind::Other))
    );
    assert_eq!(output, SENTINEL);

    reader.read_range_exact(BLOCK - 2, &mut scratch, &mut output).unwrap();
    assert_eq!(&output, &bytes[BLOCK as usize - 2..BLOCK as usize + 2]);
    reader.read_range_exact(EXTENT - 4, &mut scratch, &mut output).unwrap();
    assert_eq!(&output, &bytes[EXTENT as usize - 4..]);
    assert_eq!(source.reads, 5);
}

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args.next().ok_or_else(|| io::Error::other("expected a synthetic five-block image"))?;
    if args.next().is_some() || !fs::symlink_metadata(&path)?.is_file() {
        return Err(io::Error::other("expected one regular synthetic image"));
    }
    let mut file = File::open(Path::new(&path))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != EXTENT {
        return Err(io::Error::other("expected a 20480-byte synthetic regular file"));
    }
    let mut bytes = [0; EXTENT as usize];
    file.read_exact(&mut bytes)?;
    verify(Cursor::new(&bytes), &bytes);
    verify(file, &bytes);
    println!("Memory and regular-file ranges agree");
    Ok(())
}
