//! The offline pair owner holds the endpoint issuer, task roots and one private
//! queue ledger together. The page tables are host data and never active.
use super::*;
use mrml_kernel::arch::x86_64::{
    Mapping, PagePermissions, PageTableBuildError, PageTableBuilder, PageTableStore, VirtAddr,
};
use mrml_kernel::{
    CapabilitySpace, MemoryMappingId, MemoryPoolTable, MicrovmPeerPageIdentity,
    MicrovmPeerPageProjection, PhysAddr, reserve_microvm_peer_page_projection,
};

#[repr(align(4096))]
struct Page([u64; 512]);

#[derive(Default)]
struct Tables(Vec<Box<Page>>);

impl Tables {
    fn index(&self, frame: PhysAddr) -> Result<usize, PageTableBuildError> {
        self.0
            .iter()
            .position(|p| p.0.as_ptr() as u64 == frame.get())
            .ok_or(PageTableBuildError::Storage)
    }
}

impl PageTableStore for Tables {
    fn allocate_zeroed(&mut self) -> Result<PhysAddr, PageTableBuildError> {
        if self.0.len() == 4 {
            return Err(PageTableBuildError::Storage);
        }
        let page = Box::new(Page([0; 512]));
        let frame =
            PhysAddr::new(page.0.as_ptr() as u64).map_err(|_| PageTableBuildError::Storage)?;
        self.0.push(page);
        Ok(frame)
    }
    fn read(&self, frame: PhysAddr, i: usize) -> Result<u64, PageTableBuildError> {
        self.0[self.index(frame)?]
            .0
            .get(i)
            .copied()
            .ok_or(PageTableBuildError::Storage)
    }
    fn write(&mut self, frame: PhysAddr, i: usize, value: u64) -> Result<(), PageTableBuildError> {
        let index = self.index(frame)?;
        *self.0[index]
            .0
            .get_mut(i)
            .ok_or(PageTableBuildError::Storage)? = value;
        Ok(())
    }
}

struct Queue {
    ledger: MemoryPoolTable<1, 1, 2>,
    caps: CapabilitySpace<8>,
    targets: [Capability; 2],
    projection: MicrovmPeerPageProjection,
    object: Capability,
    page: Box<Page>,
}

impl Queue {
    fn reserve(issuer: &FixtureIssuer) -> Self {
        let mut caps = CapabilitySpace::new();
        let targets = issuer.policy.members.map(|m| {
            caps.insert(
                ObjectId(m.vm),
                Rights::MAP.union(Rights::INSPECT).union(Rights::CONTROL),
            )
            .unwrap()
        });
        let namespace = u16::try_from(issuer.sides[0].peer.binding).unwrap();
        let mut ledger = MemoryPoolTable::new(namespace).unwrap();
        let (pool, quota) = ledger
            .create_root(
                1,
                2,
                0,
                Rights::ALLOCATE
                    .union(Rights::INSPECT)
                    .union(Rights::CONTROL),
                &mut caps,
            )
            .unwrap();
        let (projection, object) = reserve_microvm_peer_page_projection(
            &mut ledger,
            pool,
            quota,
            targets[0],
            targets[1],
            0x620,
            0x630,
            &mut caps,
        )
        .unwrap();
        Self {
            ledger,
            caps,
            targets,
            projection,
            object,
            page: Box::new(Page([0; 512])),
        }
    }
    fn mapping(&self, i: usize) -> MemoryMappingId {
        [
            self.projection.first_mapping(),
            self.projection.second_mapping(),
        ][i]
    }
    fn leaf(&self, i: usize) -> Mapping {
        let page = [
            self.projection.first_virtual_page(),
            self.projection.second_virtual_page(),
        ][i];
        Mapping::new(
            VirtAddr::new(page * 4096).unwrap(),
            PhysAddr::new(self.page.0.as_ptr() as u64).unwrap(),
            1,
            PagePermissions::USER_READ_WRITE,
        )
        .unwrap()
    }
    fn validate(&self) -> Result<(), Error> {
        self.projection
            .validate_live_reservations(
                &self.ledger,
                self.targets[0],
                self.targets[1],
                self.object,
                &self.caps,
            )
            .map_err(|_| Error::Peer)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SelectionForQueue {
    queue: MicrovmPeerPageIdentity,
    mapping: MemoryMappingId,
    peer: Peer,
}

struct RelayPair {
    issuer: FixtureIssuer,
    workload: [PageTableBuilder<Tables>; 2],
    relay: [PageTableBuilder<Tables>; 2],
    selected: [SelectionForQueue; 2],
    // Last in drop order. Both unpublished trees die before their backing.
    queue: Option<Queue>,
}

impl RelayPair {
    fn install() -> Self {
        let roots = || [0, 1].map(|_| PageTableBuilder::new(Tables::default()).unwrap());
        let mut workload = roots();
        let relay = roots();
        let mut approved = policy();
        for (i, member) in approved.members.iter_mut().enumerate() {
            member.workload.root = workload[i].root().get();
            member.relay.root = relay[i].root().get();
        }
        let observed = approved.members.map(|m| (approved.selection, m));
        let mut issuer = FixtureIssuer::new(Some(approved), observed).unwrap();
        let queue = Queue::reserve(&issuer);
        queue.validate().unwrap();
        let selected = [0, 1].map(|i| {
            let peer = issuer.sides[i].peer;
            let root = issuer.sides[i]
                .local
                .runtime()
                .context(peer.workload)
                .unwrap()
                .page_table();
            assert_eq!(root, workload[i].root());
            let leaf = queue.leaf(i);
            // Fresh roots have no intermediate table for this address.
            assert_eq!(
                workload[i].verify_unmapped(leaf),
                Err(PageTableBuildError::NotMapped)
            );
            workload[i].map(leaf).unwrap();
            workload[i].verify_mapped(leaf).unwrap();
            SelectionForQueue {
                queue: queue.projection.identity(),
                mapping: queue.mapping(i),
                peer,
            }
        });
        issuer.bind(&approved, issuer.routes()).unwrap();
        Self {
            issuer,
            workload,
            relay,
            selected,
            queue: Some(queue),
        }
    }

    fn inspect(&self, i: usize, request: SelectionForQueue, send: Capability) -> Result<(), Error> {
        if self.issuer.phase != Phase::Bound {
            return Err(Error::Closed);
        }
        let side = self.issuer.sides.get(i).ok_or(Error::Peer)?;
        let queue = self.queue.as_ref().ok_or(Error::Closed)?;
        queue.validate()?;
        let peer = side.peer;
        if request != self.selected[i]
            || request.peer != peer
            || request.queue != queue.projection.identity()
            || request.mapping != queue.mapping(i)
            || [
                queue.projection.first_target(),
                queue.projection.second_target(),
            ][i] != ObjectId(peer.member.vm)
        {
            return Err(Error::Peer);
        }
        let runtime = side.local.runtime();
        for (task, root) in [
            (peer.workload, self.workload[i].root()),
            (peer.relay, self.relay[i].root()),
        ] {
            if runtime.construction_pending(task) != Ok(true)
                || runtime.construction_quarantined(task) != Ok(false)
                || runtime.context(task).map_err(|_| Error::Task)?.page_table() != root
                || runtime.validate_unique_page_table_root(task).is_err()
            {
                return Err(Error::Task);
            }
        }
        self.workload[i]
            .verify_mapped(queue.leaf(i))
            .map_err(|_| Error::Peer)?;
        side.local.verify_leaves()?;
        if side.local.leaves()[0] != Some(send) {
            return Err(Error::Grant);
        }
        runtime
            .authorize_capability_exact(peer.workload, send, Rights::SIGNAL, peer.endpoint)
            .map_err(|_| Error::Grant)
    }

    fn withdraw(&mut self) -> Result<(), Error> {
        self.issuer.withdraw()?;
        if let Some(queue) = &self.queue {
            for i in (0..2).rev() {
                let leaf = queue.leaf(i);
                if self.workload[i].verify_unmapped(leaf).is_err() {
                    self.workload[i]
                        .unmap_exact(leaf)
                        .map_err(|_| Error::Cleanup)?;
                    self.workload[i]
                        .verify_unmapped(leaf)
                        .map_err(|_| Error::Cleanup)?;
                }
            }
            // The entire one-page host ledger is private to this fixture.
            self.queue = None;
        }
        Ok(())
    }
}

#[test]
fn installed_queue_requires_the_issuers_current_local_send() {
    let mut pair = RelayPair::install();
    for i in 0..2 {
        let selected = pair.selected[i];
        let side = &pair.issuer.sides[i];
        let send = side.local.leaves()[0].unwrap();
        assert_eq!(pair.inspect(i, selected, send), Ok(()));
        let wrong = SelectionForQueue {
            mapping: pair.selected[1 - i].mapping,
            ..selected
        };
        assert_eq!(pair.inspect(i, wrong, send), Err(Error::Peer));
        assert!(side.local.runtime().current().is_none());
    }
    let selected = pair.selected[0];
    let side = &mut pair.issuer.sides[0];
    let old = side.local.leaves()[0].unwrap();
    side.local.revoke_leaf(selected.peer.workload, old).unwrap();
    assert_eq!(pair.inspect(0, selected, old), Err(Error::Grant));
    pair.withdraw().unwrap();
    assert_closed(&pair.issuer);
    assert!(pair.queue.is_none());
}

#[test]
fn incomplete_queue_detach_retains_backing_until_both_roots_are_clear() {
    let mut pair = RelayPair::install();
    let queue = pair.queue.as_ref().unwrap();
    let leaf = queue.leaf(0);
    let readonly = Mapping::new(
        leaf.virtual_start(),
        leaf.physical_start(),
        1,
        PagePermissions::USER_READ,
    )
    .unwrap();
    pair.workload[0].unmap_exact(leaf).unwrap();
    pair.workload[0].map(readonly).unwrap();
    assert_eq!(pair.withdraw(), Err(Error::Cleanup));
    assert_closed(&pair.issuer);
    let retained = pair.queue.as_ref().unwrap();
    retained.validate().unwrap();
    pair.workload[1].verify_unmapped(retained.leaf(1)).unwrap();
    pair.workload[0].verify_mapped(readonly).unwrap();
    pair.workload[0].unmap_exact(readonly).unwrap();
    pair.withdraw().unwrap();
    assert!(pair.queue.is_none());
    pair.withdraw().unwrap();
}
