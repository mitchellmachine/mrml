//! Offline producer for two unpublished files in one owner-controlled image transaction.
use super::{PAYLOADS, verify_reader};
use std::io::{self, Read};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payload {
    Kernel,
    Initramfs,
}

/// The owner binds two distinct private objects on one fresh disposable image.
/// Append checks WRITE and RESIZE for each growth. Freeze returns an immutable
/// (volume, object, generation) selection. Readback and publication must use
/// precisely that selection. Publish checks owner authority and commits both
/// selections in one recovery-root transaction. Errors and uncommitted Drop
/// leave the old root intact; the owner reclaims unreachable staging data.
pub trait PrivateImagePair: Sized {
    type Generation: Eq;
    fn append(&mut self, file: Payload, offset: u64, bytes: &[u8]) -> io::Result<()>;
    fn freeze(&mut self, file: Payload) -> io::Result<Self::Generation>;
    fn reader(
        &mut self,
        file: Payload,
        generation: &Self::Generation,
    ) -> io::Result<impl Read + '_>;
    fn publish(self, generations: &[Self::Generation; 2]) -> io::Result<()>;
}

/// Only the audited pins can reach this public entry point. The result is in
/// kernel/initramfs order and conveys neither file handles nor launch rights.
pub fn provision<T: PrivateImagePair>(
    transaction: T,
    kernel: &mut dyn Read,
    initrd: &mut dyn Read,
) -> Result<[T::Generation; 2], String> {
    stage_pair(
        transaction,
        [kernel, initrd],
        PAYLOADS.map(|(_, _, size, hash)| (size, hash)),
    )
}

fn stage_pair<T: PrivateImagePair>(
    mut tx: T,
    sources: [&mut dyn Read; 2],
    pins: [(u64, &str); 2],
) -> Result<[T::Generation; 2], String> {
    let mut buf = vec![0; 64 * 1024];
    let mut stage = |file, input: &mut dyn Read, (size, hash): (u64, &str)| {
        let mut offset = 0;
        while offset < size {
            let n = (size - offset).min(buf.len() as u64) as usize;
            input.read_exact(&mut buf[..n]).map_err(|e| e.to_string())?;
            tx.append(file, offset, &buf[..n])
                .map_err(|e| e.to_string())?;
            offset += n as u64;
        }
        if input.read(&mut buf[..1]).map_err(|e| e.to_string())? != 0 {
            return Err("input exceeds pinned length".to_string());
        }
        let generation = tx.freeze(file).map_err(|e| e.to_string())?;
        let reader = tx.reader(file, &generation).map_err(|e| e.to_string())?;
        verify_reader(reader, size, hash)?;
        Ok(generation)
    };
    let [kernel, initrd] = sources;
    let generations = [
        stage(Payload::Kernel, kernel, pins[0])?,
        stage(Payload::Initramfs, initrd, pins[1])?,
    ];
    if generations[0] == generations[1] {
        return Err("duplicate staged generation".into());
    }
    tx.publish(&generations).map_err(|e| e.to_string())?;
    Ok(generations)
}

#[cfg(test)]
mod tests {
    use super::*;
    const PIN: (u64, &str) = (
        3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    struct Fixture<'a> {
        root: &'a mut Option<[u64; 2]>,
        private: [Vec<u8>; 2],
        deny_publish: bool,
    }
    impl PrivateImagePair for Fixture<'_> {
        type Generation = u64;
        fn append(&mut self, file: Payload, offset: u64, bytes: &[u8]) -> io::Result<()> {
            let data = &mut self.private[file as usize];
            assert_eq!(data.len() as u64, offset);
            data.extend_from_slice(bytes);
            Ok(())
        }
        fn freeze(&mut self, file: Payload) -> io::Result<u64> {
            Ok(42 + file as u64)
        }
        fn reader(&mut self, file: Payload, generation: &u64) -> io::Result<impl Read + '_> {
            assert_eq!(*generation, 42 + file as u64);
            Ok(self.private[file as usize].as_slice())
        }
        fn publish(self, pair: &[u64; 2]) -> io::Result<()> {
            if self.deny_publish {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            assert_eq!(*pair, [42, 43]);
            *self.root = Some(*pair);
            Ok(())
        }
    }
    #[test]
    fn rollback_or_publish_exact_frozen_pair() {
        for (second, deny, succeeds) in [
            (&b"abd"[..], false, false),
            (b"ab", false, false),
            (b"abcd", false, false),
            (b"abc", true, false),
            (b"abc", false, true),
        ] {
            let mut root = Some([11, 12]);
            let tx = Fixture {
                root: &mut root,
                private: Default::default(),
                deny_publish: deny,
            };
            let result = stage_pair(tx, [&mut &b"abc"[..], &mut &second[..]], [PIN; 2]);
            assert_eq!(result.is_ok(), succeeds);
            if succeeds {
                assert_eq!(result.unwrap(), [42, 43]);
            }
            assert_eq!(root, Some(if succeeds { [42, 43] } else { [11, 12] }));
        }
    }
}
