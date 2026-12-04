//! Host-only inspection of a construction-pending task. Host addresses identify
//! live, aligned storage in this process. They are never installed in hardware.
#[path = "stopped_queue_alias.rs"]
pub(crate) mod queue_alias;

use crate::stopped_fixture::{MEMBERS, StoppedCustody, StoppedRegistrationIds};
use mrml_kernel::arch::x86_64::{
    AddressSpace, Mapping, PageTableBuildError, PageTableBuilder, PageTableStore, UserContext,
    map_pe_image,
};
use mrml_kernel::{
    PeAllocatedRegion, PeLoadRegion, PhysAddr, Priority, TaskId, TaskRuntime, VerifiedExecutable,
};
use mrml_package_format::ActivatedSystemRelease;
extern crate std;
use std::{boxed::Box, vec::Vec};

const PAGE: usize = 4096;
const IMAGE_PAGES: usize = 3;

/// Captured by the recovery owner from its selected verified executable before
/// it mutably lends the staging reservation.
pub(crate) struct ImageLayout {
    digest: [u8; 64],
    base: u64,
    regions: Vec<PeLoadRegion>,
}

impl ImageLayout {
    pub(crate) fn from_selected(
        executable: &VerifiedExecutable<'_>,
    ) -> Result<Self, mrml_kernel::PeError> {
        let image = executable.image();
        Ok(Self {
            digest: *executable.artifact().digest(),
            base: image.image_base(),
            regions: (0..image.load_region_count())
                .map(|i| image.load_region(i))
                .collect::<Result<_, _>>()?,
        })
    }

    fn mappings(&self, bytes: &[u8]) -> Option<AddressSpace<IMAGE_PAGES>> {
        if bytes.len() != IMAGE_PAGES * PAGE
            || bytes.as_ptr().align_offset(PAGE) != 0
            || self.regions.len() > IMAGE_PAGES
        {
            return None;
        }
        let base = PhysAddr::new(bytes.as_ptr() as u64).ok()?;
        let mut allocations = [None; IMAGE_PAGES];
        for (out, region) in allocations.iter_mut().zip(&self.regions) {
            *out = Some(
                PeAllocatedRegion::from_contiguous_image(*region, base, IMAGE_PAGES as u64).ok()?,
            );
        }
        let mut plan = AddressSpace::new();
        map_pe_image(
            &mut plan,
            self.base,
            true,
            &allocations,
            self.regions.len(),
            &mut [None; IMAGE_PAGES],
        )
        .ok()?;
        // These exact two images cover every page. The PE mapper rejects
        // overlaps and each allocation must be inside the retained slice.
        (plan.mappings().map(|m| m.pages()).sum::<u64>() == IMAGE_PAGES as u64).then_some(plan)
    }
}

#[repr(align(4096))]
struct Table([u64; 512]);

// This fixture needs four levels for one contiguous three-page user image.
#[derive(Default)]
struct HostTables(Vec<Box<Table>>);

impl HostTables {
    fn index(&self, frame: PhysAddr) -> Result<usize, PageTableBuildError> {
        self.0
            .iter()
            .position(|table| table.0.as_ptr() as u64 == frame.get())
            .ok_or(PageTableBuildError::Storage)
    }
}

impl PageTableStore for HostTables {
    fn allocate_zeroed(&mut self) -> Result<PhysAddr, PageTableBuildError> {
        if self.0.len() == 4 {
            return Err(PageTableBuildError::Storage);
        }
        let table = Box::new(Table([0; 512]));
        let frame =
            PhysAddr::new(table.0.as_ptr() as u64).map_err(|_| PageTableBuildError::Storage)?;
        self.0.push(table);
        Ok(frame)
    }

    fn read(&self, frame: PhysAddr, entry: usize) -> Result<u64, PageTableBuildError> {
        self.0[self.index(frame)?]
            .0
            .get(entry)
            .copied()
            .ok_or(PageTableBuildError::Storage)
    }

    fn write(
        &mut self,
        frame: PhysAddr,
        entry: usize,
        value: u64,
    ) -> Result<(), PageTableBuildError> {
        let index = self.index(frame)?;
        *self.0[index]
            .0
            .get_mut(entry)
            .ok_or(PageTableBuildError::Storage)? = value;
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Selection,
    Mapping,
    Task,
}

struct BlockedImage<'a, C> {
    _custody: &'a C,
    expected: AddressSpace<IMAGE_PAGES>,
    tables: PageTableBuilder<HostTables>,
    runtime: TaskRuntime<1, 1>,
    task: TaskId,
}

impl<'a, C: StoppedCustody> BlockedImage<'a, C> {
    fn prepare(
        custody: &'a C,
        activation: ActivatedSystemRelease,
        role: usize,
        registration: StoppedRegistrationIds,
        layout: &ImageLayout,
    ) -> Result<Self, Refusal> {
        let member = custody
            .completed_images()
            .get(role)
            .ok_or(Refusal::Selection)?;
        let image = member.image();
        if custody.lease().activation() != activation
            || custody.lease().registrations()[role] != registration
            || (image.object(), member.ram(), member.vcpu()) != registration
            || (image.spec().domain(), layout.digest) != MEMBERS[role]
            || *image.digest() != layout.digest
            || member.pages() != IMAGE_PAGES as u64
        {
            return Err(Refusal::Selection);
        }
        let expected = layout.mappings(image.image()).ok_or(Refusal::Mapping)?;
        let mut tables =
            PageTableBuilder::new(HostTables::default()).map_err(|_| Refusal::Mapping)?;
        for mapping in expected.mappings() {
            tables.map(mapping).map_err(|_| Refusal::Mapping)?;
        }
        // There is no runnable stack, peer grant or construction commit.
        let context =
            UserContext::new(tables.root(), image.entry(), 0x70_0000).map_err(|_| Refusal::Task)?;
        let mut runtime = TaskRuntime::new(1000, 1).map_err(|_| Refusal::Task)?;
        let task = runtime
            .create_for_construction(Priority::NORMAL, context)
            .map_err(|_| Refusal::Task)?;
        Ok(Self {
            _custody: custody,
            expected,
            tables,
            runtime,
            task,
        })
    }

    fn inspect(&self, task: TaskId) -> Result<(), Refusal> {
        if task != self.task
            || self.runtime.construction_pending(task) != Ok(true)
            || self.runtime.construction_quarantined(task) != Ok(false)
            || self.runtime.validate_unique_page_table_root(task).is_err()
            || self
                .runtime
                .context(task)
                .map_err(|_| Refusal::Task)?
                .page_table()
                != self.tables.root()
        {
            return Err(Refusal::Task);
        }
        for mapping in self.expected.mappings() {
            self.tables
                .verify_mapped(mapping)
                .map_err(|_| Refusal::Mapping)?;
        }
        Ok(())
    }
}

pub(crate) fn check_pair<C: StoppedCustody>(
    custody: &C,
    activation: ActivatedSystemRelease,
    registrations: [StoppedRegistrationIds; 2],
    layouts: &[ImageLayout; 2],
) {
    for i in 0..2 {
        let prepare = |layout, registration| {
            BlockedImage::prepare(custody, activation, i, registration, layout)
        };
        assert_eq!(
            prepare(&layouts[1 - i], registrations[i]).err(),
            Some(Refusal::Selection)
        );
        assert_eq!(
            prepare(&layouts[i], registrations[1 - i]).err(),
            Some(Refusal::Selection)
        );
        let mut owned = prepare(&layouts[i], registrations[i]).unwrap();
        let task = owned.task;
        assert_eq!(owned.inspect(task), Ok(()));
        assert_eq!(
            owned.inspect(TaskId::from_token(task.token() + (1 << 32))),
            Err(Refusal::Task)
        );
        let last = owned.expected.mappings().last().unwrap();
        owned.tables.unmap_exact(last).unwrap();
        assert_eq!(owned.inspect(task), Err(Refusal::Mapping));
        // Substitute the same offset from the other live owner's actual image.
        let images = custody.completed_images();
        let offset = last.physical_start().get() - images[i].image().image().as_ptr() as u64;
        let other = PhysAddr::new(images[1 - i].image().image().as_ptr() as u64 + offset).unwrap();
        let swapped = Mapping::new(
            last.virtual_start(),
            other,
            last.pages(),
            last.permissions(),
        )
        .unwrap();
        owned.tables.map(swapped).unwrap();
        assert_eq!(owned.inspect(task), Err(Refusal::Mapping));
        owned.tables.unmap_exact(swapped).unwrap();
        // Preserve the original frames but change one region's final protection.
        use mrml_kernel::arch::x86_64::PagePermissions;
        let different = if last.permissions() == PagePermissions::USER_READ {
            PagePermissions::USER_READ_EXECUTE
        } else {
            PagePermissions::USER_READ
        };
        let altered = Mapping::new(
            last.virtual_start(),
            last.physical_start(),
            last.pages(),
            different,
        )
        .unwrap();
        owned.tables.map(altered).unwrap();
        assert_eq!(owned.inspect(task), Err(Refusal::Mapping));
        owned.tables.unmap_exact(altered).unwrap();
        owned.tables.map(last).unwrap();
        assert_eq!(owned.inspect(task), Ok(()));
        owned.runtime.start();
        assert!(owned.runtime.current().is_none());
    }
}
