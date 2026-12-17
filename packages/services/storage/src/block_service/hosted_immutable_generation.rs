//! Safe hosted reference for an exclusive, provider-owned read generation.
//!
//! This is deliberately test-only. Native BlockServiceBackend and the block
//! protocol cannot issue an immutable-generation lease. The owned bytes here
//! are fixture backing, not a mounted file, device pin, or launch grant.

use super::{
    BlockDeviceDescriptor, BlockRights, BlockService, BlockServiceError, BlockSessionHandle,
    StoragePrincipal, validate_transfer,
};
use crate::MAX_BLOCK_TRANSFER_BYTES;
use core::{cell::RefCell, convert::Infallible};

#[derive(Debug, Eq, PartialEq)]
enum PinError {
    Session(BlockServiceError<Infallible>),
    WrongDevice,
    Unsupported,
    Busy,
    InvalidRange,
    GenerationExhausted,
}

enum Backing<const N: usize> {
    Owned([u8; N]),
    Unsupported,
}

struct State<const N: usize> {
    backing: Backing<N>,
    generation: u64,
    pinned: bool,
}

/// The descriptor and fixed-capacity bytes originate together in this hosted
/// provider. Callers cannot supply a separate generation when acquiring a pin.
struct HostedProvider<const N: usize> {
    descriptor: BlockDeviceDescriptor,
    state: RefCell<State<N>>,
}

#[must_use = "the original provider retains a pin until release is confirmed"]
struct HostedPin<'a, const N: usize, const DEVICES: usize, const SESSIONS: usize> {
    provider: &'a HostedProvider<N>,
    service: &'a BlockService<DEVICES, SESSIONS>,
    session: BlockSessionHandle,
    owner: StoragePrincipal,
    generation: u64,
}

impl<const N: usize> HostedProvider<N> {
    fn owned(descriptor: BlockDeviceDescriptor, bytes: [u8; N]) -> Option<Self> {
        let block_bytes = usize::try_from(descriptor.block_size()).ok()?;
        if N == 0
            || N > MAX_BLOCK_TRANSFER_BYTES
            || !N.is_multiple_of(block_bytes)
            || N / block_bytes != usize::try_from(descriptor.block_count()).ok()?
        {
            return None;
        }
        Some(Self {
            descriptor,
            state: RefCell::new(State {
                backing: Backing::Owned(bytes),
                generation: 1,
                pinned: false,
            }),
        })
    }

    fn unsupported(descriptor: BlockDeviceDescriptor) -> Self {
        Self {
            descriptor,
            state: RefCell::new(State {
                backing: Backing::Unsupported,
                generation: 1,
                pinned: false,
            }),
        }
    }

    fn descriptor(&self) -> BlockDeviceDescriptor {
        self.descriptor
    }

    fn issue<'a, const DEVICES: usize, const SESSIONS: usize>(
        &'a self,
        service: &'a BlockService<DEVICES, SESSIONS>,
        session: BlockSessionHandle,
        owner: StoragePrincipal,
    ) -> Result<HostedPin<'a, N, DEVICES, SESSIONS>, PinError> {
        let descriptor = service
            .authorize::<Infallible>(session, owner, BlockRights::READ)
            .map_err(PinError::Session)?;
        if descriptor != self.descriptor {
            return Err(PinError::WrongDevice);
        }
        let mut state = self.state.try_borrow_mut().map_err(|_| PinError::Busy)?;
        if matches!(state.backing, Backing::Unsupported) {
            return Err(PinError::Unsupported);
        }
        if state.pinned {
            return Err(PinError::Busy);
        }
        state.pinned = true;
        let generation = state.generation;
        drop(state);
        Ok(HostedPin {
            provider: self,
            service,
            session,
            owner,
            generation,
        })
    }

    /// The ordinary hosted write transition is refused for the entire pin.
    /// A replacement becomes visible only after explicit release.
    fn publish<const DEVICES: usize, const SESSIONS: usize>(
        &self,
        service: &BlockService<DEVICES, SESSIONS>,
        session: BlockSessionHandle,
        owner: StoragePrincipal,
        replacement: [u8; N],
    ) -> Result<u64, PinError> {
        let descriptor = service
            .authorize::<Infallible>(session, owner, BlockRights::WRITE)
            .map_err(PinError::Session)?;
        if descriptor != self.descriptor {
            return Err(PinError::WrongDevice);
        }
        let mut state = self.state.try_borrow_mut().map_err(|_| PinError::Busy)?;
        if state.pinned {
            return Err(PinError::Busy);
        }
        let next = state
            .generation
            .checked_add(1)
            .ok_or(PinError::GenerationExhausted)?;
        if matches!(state.backing, Backing::Unsupported) {
            return Err(PinError::Unsupported);
        }
        state.backing = Backing::Owned(replacement);
        state.generation = next;
        Ok(next)
    }
}

impl<const N: usize, const DEVICES: usize, const SESSIONS: usize>
    HostedPin<'_, N, DEVICES, SESSIONS>
{
    fn read(&self, block: u64, output: &mut [u8]) -> Result<(), PinError> {
        output.fill(0);
        let descriptor = self
            .service
            .authorize::<Infallible>(self.session, self.owner, BlockRights::READ)
            .map_err(PinError::Session)?;
        if descriptor != self.provider.descriptor {
            return Err(PinError::WrongDevice);
        }
        validate_transfer::<Infallible>(descriptor, block, output.len())
            .map_err(|_| PinError::InvalidRange)?;
        let state = self
            .provider
            .state
            .try_borrow()
            .map_err(|_| PinError::Busy)?;
        if !state.pinned || state.generation != self.generation {
            return Err(PinError::Busy);
        }
        let Backing::Owned(bytes) = &state.backing else {
            return Err(PinError::Unsupported);
        };
        let block_bytes =
            usize::try_from(descriptor.block_size()).map_err(|_| PinError::InvalidRange)?;
        let start = usize::try_from(block)
            .ok()
            .and_then(|value| value.checked_mul(block_bytes))
            .ok_or(PinError::InvalidRange)?;
        let source = bytes
            .get(
                start
                    ..start
                        .checked_add(output.len())
                        .ok_or(PinError::InvalidRange)?,
            )
            .ok_or(PinError::InvalidRange)?;
        output.copy_from_slice(source);
        Ok(())
    }

    /// An unconfirmed or abandoned pin leaves the provider busy, not reusable.
    fn release(self) -> Result<(), Self> {
        let Ok(mut state) = self.provider.state.try_borrow_mut() else {
            return Err(self);
        };
        if !state.pinned || state.generation != self.generation {
            drop(state);
            return Err(self);
        }
        state.pinned = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlockDeviceId, StoragePrincipal};

    const BLOCK_BYTES: usize = 4096;
    const IMAGE_BYTES: usize = BLOCK_BYTES * 2;

    fn owner(value: u64) -> StoragePrincipal {
        StoragePrincipal::new(value).unwrap()
    }

    fn provider(bytes: [u8; IMAGE_BYTES]) -> HostedProvider<IMAGE_BYTES> {
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(17).unwrap(), BLOCK_BYTES as u32, 2)
                .unwrap();
        HostedProvider::owned(descriptor, bytes).unwrap()
    }

    #[test]
    fn admitted_read_pin_blocks_replacement_until_original_release() {
        let provider = provider([0x21; IMAGE_BYTES]);
        let mut service = BlockService::<1, 2>::new();
        service.register_device(provider.descriptor()).unwrap();
        let reader = service
            .grant(provider.descriptor().id(), owner(7), BlockRights::READ)
            .unwrap();
        let writer = service
            .grant(provider.descriptor().id(), owner(8), BlockRights::WRITE)
            .unwrap();
        let pin = provider.issue(&service, reader, owner(7)).unwrap();
        let mut output = [0; BLOCK_BYTES];
        pin.read(1, &mut output).unwrap();
        assert_eq!(output, [0x21; BLOCK_BYTES]);
        assert_eq!(
            provider.publish(&service, writer, owner(8), [0x43; IMAGE_BYTES]),
            Err(PinError::Busy)
        );
        pin.read(0, &mut output).unwrap();
        assert_eq!(output, [0x21; BLOCK_BYTES]);
        assert!(pin.release().is_ok());
        service.revoke(reader, owner(7)).unwrap();
        assert_eq!(
            provider.publish(&service, writer, owner(8), [0x43; IMAGE_BYTES]),
            Ok(2)
        );
        assert!(matches!(
            provider.issue(&service, reader, owner(7)),
            Err(PinError::Session(BlockServiceError::StaleHandle))
        ));
        let next_reader = service
            .grant(provider.descriptor().id(), owner(7), BlockRights::READ)
            .unwrap();
        let successor = provider.issue(&service, next_reader, owner(7)).unwrap();
        successor.read(0, &mut output).unwrap();
        assert_eq!(output, [0x43; BLOCK_BYTES]);
        assert!(successor.release().is_ok());
    }

    #[test]
    fn unsupported_and_foreign_sessions_refuse_before_output() {
        let descriptor = provider([0; IMAGE_BYTES]).descriptor();
        let unsupported = HostedProvider::<IMAGE_BYTES>::unsupported(descriptor);
        let owned = provider([0x32; IMAGE_BYTES]);
        let sibling_descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(18).unwrap(), BLOCK_BYTES as u32, 2)
                .unwrap();
        let sibling = HostedProvider::owned(sibling_descriptor, [0x64; IMAGE_BYTES]).unwrap();
        let mut service = BlockService::<2, 2>::new();
        service.register_device(descriptor).unwrap();
        service.register_device(sibling.descriptor()).unwrap();
        let reader = service
            .grant(descriptor.id(), owner(7), BlockRights::READ)
            .unwrap();
        let writer = service
            .grant(descriptor.id(), owner(8), BlockRights::WRITE)
            .unwrap();
        assert!(matches!(
            unsupported.issue(&service, reader, owner(7)),
            Err(PinError::Unsupported)
        ));
        assert!(matches!(
            sibling.issue(&service, reader, owner(7)),
            Err(PinError::WrongDevice)
        ));
        assert!(matches!(
            owned.issue(&service, writer, owner(8)),
            Err(PinError::Session(BlockServiceError::Denied))
        ));
        assert!(matches!(
            owned.issue(&service, reader, owner(8)),
            Err(PinError::Session(BlockServiceError::Denied))
        ));
        let pin = owned.issue(&service, reader, owner(7)).unwrap();
        let mut output = [0xa5; BLOCK_BYTES];
        assert_eq!(pin.read(2, &mut output), Err(PinError::InvalidRange));
        assert_eq!(output, [0; BLOCK_BYTES]);
        assert!(pin.release().is_ok());
    }
}
