//! One fabricated Storage-owner description and one outstanding read.
//! Standalone hosted fixture with no production registration or backing provider.

use core::{cell::Cell, ptr};
use mrml_storage::{
    StorageAuthorityTable, StorageHandle, StorageObjectId, StorageObjectKind, StoragePrincipal,
    StorageRights, VolumeId,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    grant: StorageHandle,
    principal: StoragePrincipal,
    file: StorageObjectId,
    metadata_generation: u64,
    mount_generation: u64,
    provider_generation: u64,
    provider_file: u64,
    activation: u64,
    task: u64,
    description: u64,
    lease_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Unissued,
    Ready,
    Reading,
    ReturnPending,
    Drained,
    Returned(Returned),
}

struct Provider {
    identity: Identity,
    state: Cell<State>,
}

struct Lease<'a> {
    provider: &'a Provider,
}

struct AcceptedRead<'a> {
    provider: &'a Provider,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Returned(Identity);

/// Fixture-only retained owner reference acquired while holding the original lease.
struct ReceiptLookup<'a> {
    provider: &'a Provider,
}

#[derive(Debug, Eq, PartialEq)]
enum ReturnStatus {
    Unknown,
    Pending,
    Complete(Returned),
}

impl<'a> Lease<'a> {
    fn receipt_lookup(&self) -> ReceiptLookup<'a> {
        ReceiptLookup { provider: self.provider }
    }
}
enum ReturnRequest<'a> {
    Pending(Lease<'a>),
    RefusedWithOriginal(Lease<'a>),
    Complete(Returned),
}

impl Provider {
    fn issue<'a>(
        &'a self,
        authority: &StorageAuthorityTable<1>,
    ) -> Option<Lease<'a>> {
        let identity = self.identity;
        if self.state.get() != State::Unissued
            || authority.authorize(
                identity.grant, identity.principal, StorageObjectKind::File, StorageRights::READ,
            ) != Ok(identity.file)
        {
            return None;
        }
        self.state.set(State::Ready);
        Some(Lease { provider: self })
    }

    fn start_read<'a>(
        &'a self,
        lease: &Lease<'_>,
        authority: &StorageAuthorityTable<1>,
    ) -> Option<AcceptedRead<'a>> {
        let identity = self.identity;
        if !ptr::eq(self, lease.provider)
            || self.state.get() != State::Ready
            || authority.authorize(
                identity.grant, identity.principal, StorageObjectKind::File, StorageRights::READ,
            ) != Ok(identity.file)
        {
            return None;
        }
        self.state.set(State::Reading);
        Some(AcceptedRead { provider: self })
    }

    fn lookup_return(&self, owner: &ReceiptLookup<'_>, exact: Identity) -> ReturnStatus {
        if !ptr::eq(self, owner.provider) || exact != self.identity {
            return ReturnStatus::Unknown;
        }
        match self.state.get() {
            State::Unissued => ReturnStatus::Unknown,
            State::Returned(receipt) => ReturnStatus::Complete(receipt),
            State::Ready | State::Reading | State::ReturnPending | State::Drained => {
                ReturnStatus::Pending
            }
        }
    }
    fn request_return<'a>(&self, lease: Lease<'a>) -> ReturnRequest<'a> {
        if !ptr::eq(self, lease.provider) {
            return ReturnRequest::RefusedWithOriginal(lease);
        }
        match self.state.get() {
            State::Reading | State::ReturnPending => {
                self.state.set(State::ReturnPending);
                ReturnRequest::Pending(lease)
            }
            State::Ready | State::Drained => {
                let receipt = Returned(self.identity);
                self.state.set(State::Returned(receipt));
                ReturnRequest::Complete(receipt)
            }
            State::Unissued | State::Returned(_) => ReturnRequest::RefusedWithOriginal(lease),
        }
    }
}

impl AcceptedRead<'_> {
    // Consuming the fabricated provider's operation is the only drain event.
    fn finish(self) {
        let next = match self.provider.state.get() {
            State::Reading => State::Ready,
            State::ReturnPending => State::Drained,
            _ => unreachable!("the outstanding read owns this transition"),
        };
        self.provider.state.set(next);
    }
}

#[test]
fn description_return_keeps_original_until_its_provider_finishes_the_read() {
    let mut authority = StorageAuthorityTable::<1>::new();
    let principal = StoragePrincipal::new(1).unwrap();
    let file = StorageObjectId::new(VolumeId::new([101; 16]).unwrap(), 2).unwrap();
    let grant = authority.insert(file, StorageObjectKind::File, StorageRights::READ, principal)
        .unwrap();
    let identity = Identity {
        grant, principal, file, metadata_generation: 2, mount_generation: 3,
        provider_generation: 4, provider_file: 5, activation: 6, task: 7,
        description: 8, lease_sequence: 9,
    };
    let provider = Provider { identity, state: Cell::new(State::Unissued) };
    let other = Provider { identity, state: Cell::new(State::Unissued) };
    let lease = provider.issue(&authority).unwrap();
    let read = provider.start_read(&lease, &authority).unwrap();

    let ReturnRequest::Pending(lease) = provider.request_return(lease) else {
        panic!("the outstanding read must retain the original lease");
    };
    assert!(ptr::eq(lease.provider, &provider));
    assert!(provider.start_read(&lease, &authority).is_none());
    read.finish();

    let ReturnRequest::RefusedWithOriginal(lease) = other.request_return(lease) else {
        panic!("equal description data must not substitute for the originating provider");
    };
    assert_eq!(other.state.get(), State::Unissued);
    let ReturnRequest::Complete(receipt) = provider.request_return(lease) else {
        panic!("the originating provider can settle after finishing its read");
    };
    assert_eq!(receipt, Returned(identity));
    assert_eq!(provider.state.get(), State::Returned(receipt));
    assert!(provider.issue(&authority).is_none());
}

#[test]
fn lost_description_return_response_is_recovered_without_reissuing() {
    let mut authority = StorageAuthorityTable::<1>::new();
    let principal = StoragePrincipal::new(1).unwrap();
    let file = StorageObjectId::new(VolumeId::new([102; 16]).unwrap(), 2).unwrap();
    let grant = authority.insert(file, StorageObjectKind::File, StorageRights::READ, principal)
        .unwrap();
    let identity = Identity {
        grant, principal, file, metadata_generation: 2, mount_generation: 3,
        provider_generation: 4, provider_file: 5, activation: 6, task: 7,
        description: 8, lease_sequence: 9,
    };
    let provider = Provider { identity, state: Cell::new(State::Unissued) };
    let other = Provider { identity, state: Cell::new(State::Unissued) };
    let lease = provider.issue(&authority).unwrap();
    let owner = lease.receipt_lookup();
    let read = provider.start_read(&lease, &authority).unwrap();
    let ReturnRequest::Pending(lease) = provider.request_return(lease) else {
        panic!("the accepted read must keep the return pending");
    };
    assert_eq!(provider.lookup_return(&owner, identity), ReturnStatus::Pending);

    read.finish();
    assert_eq!(provider.lookup_return(&owner, identity), ReturnStatus::Pending);
    assert!(matches!(provider.request_return(lease), ReturnRequest::Complete(_)));

    authority.revoke(grant, principal).unwrap();
    let stale = Identity { provider_generation: identity.provider_generation - 1, ..identity };
    assert_eq!(provider.lookup_return(&owner, stale), ReturnStatus::Unknown);
    assert_eq!(other.lookup_return(&owner, identity), ReturnStatus::Unknown);
    for _ in 0..2 {
        assert_eq!(
            provider.lookup_return(&owner, identity),
            ReturnStatus::Complete(Returned(identity))
        );
    }
    assert_eq!(provider.state.get(), State::Returned(Returned(identity)));
    assert_eq!(other.state.get(), State::Unissued);
    assert!(authority.authorize(grant, principal, StorageObjectKind::File, StorageRights::READ).is_err());
    assert!(provider.issue(&authority).is_none());
}
