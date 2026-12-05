//! Private, host-only installation into the two signed fixture roots. All tables,
//! guest maps and the entire one-page test ledger die inside this fixture.
use super::*;
use mrml_kernel::arch::x86_64::{PagePermissions, VirtAddr};
use mrml_kernel::{
    Capability, CapabilitySpace, GuestMappingId, GuestMemory, GuestRegion, MemoryMappingId,
    MemoryPoolTable, MicrovmPeerPageProjection, ObjectId, Rights,
    reserve_microvm_peer_page_projection,
};

pub(crate) const FIXTURE_QUEUE_LEDGER: u16 = 0x914;

struct Member<'a, C> {
    image: BlockedImage<'a, C>,
    target: ObjectId,
    memory: GuestMemory<1>,
    installed: Option<GuestMappingId>,
}

// Keep roots and guest maps ahead of the backing in drop order. No reference to
// a root, writable page or ledger leaves this owner, including on test failure.
struct Installer<'a, C> {
    members: [Member<'a, C>; 2],
    projection: MicrovmPeerPageProjection,
    ledger: MemoryPoolTable<1, 1, 2>,
    caps: CapabilitySpace<8>,
    targets: [Capability; 2],
    object: Capability,
    backing: Box<Table>,
}

// The shared borrow keeps the installer and its ledger in custody while the
// consumer inspects the selected member. Only the installer constructs this view.
pub(crate) struct InstalledAlias<'a> {
    projection: &'a MicrovmPeerPageProjection,
    pub(crate) reservation: MemoryMappingId,
    pub(crate) alias: &'a GuestMappingId,
    pub(crate) task: TaskId,
    pub(crate) root: PhysAddr,
}

impl InstalledAlias<'_> {
    pub(crate) fn projection(&self) -> &MicrovmPeerPageProjection {
        self.projection
    }

    pub(crate) fn queue(&self) -> mrml_kernel::MicrovmPeerPageIdentity {
        self.projection.identity()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Selector {
    root: PhysAddr,
    task: TaskId,
    reservation: MemoryMappingId,
    alias: GuestMappingId,
}

impl<'a, C: StoppedCustody> Installer<'a, C> {
    fn new(images: [BlockedImage<'a, C>; 2], pages: [u64; 2]) -> Self {
        // The harness assigns a target once to each owned root before reserving.
        let [ping, pong] = images;
        let member = |image, target| Member {
            image,
            target,
            memory: GuestMemory::new(),
            installed: None,
        };
        let members = [member(ping, ObjectId(1)), member(pong, ObjectId(2))];
        let mut caps = CapabilitySpace::new();
        let targets = members.each_ref().map(|m| {
            caps.insert(
                m.target,
                Rights::MAP.union(Rights::INSPECT).union(Rights::CONTROL),
            )
            .unwrap()
        });
        let mut ledger = MemoryPoolTable::new(FIXTURE_QUEUE_LEDGER).unwrap();
        let (pool, quota) = ledger
            .create_root(
                1,
                2,
                0,
                Rights::ALLOCATE
                    .union(Rights::CONTROL)
                    .union(Rights::INSPECT),
                &mut caps,
            )
            .unwrap();
        let (projection, object) = reserve_microvm_peer_page_projection(
            &mut ledger,
            pool,
            quota,
            targets[0],
            targets[1],
            pages[0],
            pages[1],
            &mut caps,
        )
        .unwrap();
        Self {
            members,
            projection,
            ledger,
            caps,
            targets,
            object,
            backing: Box::new(Table([0; 512])),
        }
    }

    fn reservation(&self, i: usize) -> (MemoryMappingId, u64, ObjectId) {
        let p = &self.projection;
        [
            (p.first_mapping(), p.first_virtual_page(), p.first_target()),
            (
                p.second_mapping(),
                p.second_virtual_page(),
                p.second_target(),
            ),
        ][i]
    }

    fn mappings(&self, i: usize) -> Result<(GuestRegion, Mapping), Refusal> {
        let (id, page, target) = self.reservation(i);
        let info = self
            .ledger
            .mapping_info(id, self.targets[i], &self.caps)
            .map_err(|_| Refusal::Mapping)?;
        if info.virtual_page() != page || self.members[i].target != target {
            return Err(Refusal::Selection);
        }
        // GPAs are fixture-local. The host frame comes from the one retained allocation.
        let gpa = PhysAddr::new([0x20_0000, 0x30_0000][i]).unwrap();
        let host = PhysAddr::new(self.backing.0.as_ptr() as u64).map_err(|_| Refusal::Mapping)?;
        let region =
            GuestRegion::new(gpa.get(), host, 1, true, false).map_err(|_| Refusal::Mapping)?;
        let va = VirtAddr::new(page.checked_mul(PAGE as u64).ok_or(Refusal::Mapping)?)
            .map_err(|_| Refusal::Mapping)?;
        let leaf = Mapping::new(va, gpa, 1, PagePermissions::USER_READ_WRITE)
            .map_err(|_| Refusal::Mapping)?;
        Ok((region, leaf))
    }

    fn check_reservation(&self) -> Result<(), Refusal> {
        self.projection
            .validate_live_reservations(
                &self.ledger,
                self.targets[0],
                self.targets[1],
                self.object,
                &self.caps,
            )
            .map_err(|_| Refusal::Mapping)
    }

    fn install_member(&mut self, i: usize) -> Result<(), Refusal> {
        let (region, leaf) = self.mappings(i)?;
        let member = &mut self.members[i];
        member.image.inspect(member.image.task)?;
        // The test uses existing leaf tables in the signed image's hierarchy.
        member
            .image
            .tables
            .verify_unmapped(leaf)
            .map_err(|_| Refusal::Mapping)?;
        member.installed = Some(member.memory.map(region).map_err(|_| Refusal::Mapping)?);
        member
            .image
            .tables
            .map(leaf)
            .map_err(|_| Refusal::Mapping)?;
        member
            .image
            .tables
            .verify_mapped(leaf)
            .map_err(|_| Refusal::Mapping)
    }

    fn install(&mut self) -> Result<(), Refusal> {
        if self.members.iter().any(|m| m.installed.is_some()) {
            return Err(Refusal::Mapping);
        }
        self.check_reservation()?;
        for i in 0..2 {
            if let Err(error) = self.install_member(i) {
                self.withdraw()?;
                return Err(error);
            }
        }
        Ok(())
    }

    fn installed_alias(&self, i: usize) -> Result<InstalledAlias<'_>, Refusal> {
        let member = self.members.get(i).ok_or(Refusal::Selection)?;
        let alias = member.installed.as_ref().ok_or(Refusal::Selection)?;
        self.check_reservation()?;
        member.image.inspect(member.image.task)?;
        let (region, leaf) = self.mappings(i)?;
        if member.memory.region(*alias) != Ok(region) {
            return Err(Refusal::Selection);
        }
        member
            .image
            .tables
            .verify_mapped(leaf)
            .map_err(|_| Refusal::Mapping)?;
        Ok(InstalledAlias {
            projection: &self.projection,
            reservation: self.reservation(i).0,
            alias,
            task: member.image.task,
            root: member.image.tables.root(),
        })
    }

    fn inspect(&self, i: usize, expected: Selector) -> Result<(), Refusal> {
        let installed = self.installed_alias(i)?;
        if expected.task != installed.task {
            return Err(Refusal::Task);
        }
        if expected.root != installed.root
            || expected.reservation != installed.reservation
            || expected.alias != *installed.alias
        {
            return Err(Refusal::Selection);
        }
        Ok(())
    }

    fn withdraw(&mut self) -> Result<(), Refusal> {
        for i in (0..2).rev() {
            let Some(alias) = self.members[i].installed else {
                continue;
            };
            let (region, leaf) = self.mappings(i)?;
            let member = &mut self.members[i];
            if member.memory.region(alias) != Ok(region) {
                return Err(Refusal::Mapping);
            }
            if member.image.tables.verify_unmapped(leaf).is_err() {
                member
                    .image
                    .tables
                    .unmap_exact(leaf)
                    .map_err(|_| Refusal::Mapping)?;
                member
                    .image
                    .tables
                    .verify_unmapped(leaf)
                    .map_err(|_| Refusal::Mapping)?;
            }
            member.memory.unmap(alias).map_err(|_| Refusal::Mapping)?;
            member.installed = None;
        }
        Ok(())
    }
}

pub(crate) fn check<C: StoppedCustody>(
    custody: &C,
    activation: ActivatedSystemRelease,
    regs: [StoppedRegistrationIds; 2],
    layouts: &[ImageLayout; 2],
    inspect_pair: impl FnOnce(&[InstalledAlias<'_>; 2]),
) {
    let images = [0, 1]
        .map(|i| BlockedImage::prepare(custody, activation, i, regs[i], &layouts[i]).unwrap());
    let pages = [0, 1].map(|i| layouts[i].base / PAGE as u64 + IMAGE_PAGES as u64 + i as u64);
    let tasks = images.each_ref().map(|image| {
        (
            image.task,
            image.runtime.context(image.task).unwrap().page_table(),
        )
    });
    let mut pair = Installer::new(images, pages);
    let reservations = [
        pair.projection.first_mapping(),
        pair.projection.second_mapping(),
    ];
    assert!(matches!(pair.installed_alias(0), Err(Refusal::Selection)));
    let (_, second) = pair.mappings(1).unwrap();
    let other = Mapping::new(
        second.virtual_start(),
        PhysAddr::new(0x40_0000).unwrap(),
        1,
        PagePermissions::USER_READ,
    )
    .unwrap();
    pair.members[1].image.tables.map(other).unwrap();
    assert_eq!(pair.install(), Err(Refusal::Mapping));
    assert!(pair.members.iter().all(|m| m.installed.is_none()));
    pair.members[0]
        .image
        .tables
        .verify_unmapped(pair.mappings(0).unwrap().1)
        .unwrap();
    pair.members[1].image.tables.unmap_exact(other).unwrap();
    pair.install().unwrap();
    inspect_pair(&[
        pair.installed_alias(0).unwrap(),
        pair.installed_alias(1).unwrap(),
    ]);
    let selected = [0, 1].map(|i| Selector {
        task: tasks[i].0,
        root: tasks[i].1,
        reservation: reservations[i],
        alias: pair.members[i].installed.unwrap(),
    });
    for i in 0..2 {
        let view = pair.installed_alias(i).unwrap();
        assert_eq!(view.reservation, reservations[i]);
        assert_eq!(*view.alias, selected[i].alias);
        assert_eq!((view.task, view.root), tasks[i]);
        assert_eq!(pair.inspect(i, selected[i]), Ok(()));
        assert!(pair.inspect(i, selected[1 - i]).is_err());
        assert_eq!(
            pair.inspect(
                i,
                Selector {
                    root: tasks[1 - i].1,
                    ..selected[i]
                }
            ),
            Err(Refusal::Selection)
        );
        // The first member spent an alias generation during partial-install rollback.
        assert_ne!(selected[0].alias, selected[1].alias);
        assert_eq!(
            pair.inspect(
                i,
                Selector {
                    alias: selected[1 - i].alias,
                    ..selected[i]
                }
            ),
            Err(Refusal::Selection)
        );
        assert!(
            pair.inspect(
                i,
                Selector {
                    reservation: selected[1 - i].reservation,
                    ..selected[i]
                }
            )
            .is_err()
        );
        let stale = TaskId::from_token(selected[i].task.token() + (1 << 32));
        assert_eq!(
            pair.inspect(
                i,
                Selector {
                    task: stale,
                    ..selected[i]
                }
            ),
            Err(Refusal::Task)
        );
    }
    pair.members[1].image.tables.unmap_exact(second).unwrap();
    pair.members[1].image.tables.map(other).unwrap();
    assert_eq!(pair.inspect(1, selected[1]), Err(Refusal::Mapping));
    assert_eq!(pair.withdraw(), Err(Refusal::Mapping));
    assert!(pair.members.iter().all(|m| m.installed.is_some()));
    assert_eq!(pair.inspect(0, selected[0]), Ok(()));
    assert_eq!(pair.install(), Err(Refusal::Mapping));
    pair.members[1].image.tables.unmap_exact(other).unwrap();
    pair.members[1].image.tables.map(second).unwrap();
    pair.withdraw().unwrap();
    pair.install().unwrap();
    for i in 0..2 {
        assert_eq!(pair.inspect(i, selected[i]), Err(Refusal::Selection));
    }
    pair.withdraw().unwrap();
    for (i, old) in selected.into_iter().enumerate() {
        assert!(matches!(pair.installed_alias(i), Err(Refusal::Selection)));
        assert!(pair.members[i].memory.region(old.alias).is_err());
        pair.members[i]
            .image
            .tables
            .verify_unmapped(pair.mappings(i).unwrap().1)
            .unwrap();
        pair.members[i].image.inspect(old.task).unwrap();
    }
}
