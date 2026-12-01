//! Package input for the hosted application launcher. The operator supplies
//! both trust roots. The selected profile still decides which application
//! may launch, where it runs and which resources it receives.
use mrml_crypto::{LAMPORT_PUBLIC_KEY_BYTES, Sha3_512};
use mrml_error::{Result, anyhow};
use mrml_kernel::{
    ArtifactKind, MAX_APPLICATION_IMAGE_BYTES, MAX_SERVICE_IMAGE_BYTES,
    SIGNED_ARTIFACT_OVERHEAD_BYTES, SignedArtifact, TrustRoot, VerifiedExecutable,
};
use mrml_package_format::{MAX_BOOT_PACKAGE_BYTES, parse};
use mrml_runtime::{Text, Vector, read_file_bounded};

/// The existing device-free application handoff reserves these pages below
/// 0x00b00000. Only pages actually used by the signed launch are charged.
pub(super) const ARENA_START: u64 = 0x00a0_1000;
pub(super) const ARENA_PAGES: u64 = 0xff;
pub(super) const IMAGE_START: u64 = 0x00a2_0000;
pub(super) const STACK_PAGES: u64 = 8;
pub(super) const TABLE_PAGES: u64 = 32;

pub(super) struct PhysicalLayout {
    pub stack: u64,
    pub tables: u64,
}

impl PhysicalLayout {
    /// Keep the signed envelope and image base fixed. Move only the stack
    /// and table arena when the mapped PE needs more private pages.
    pub fn new(artifact_bytes: u64, image_pages: u64) -> Result<Self> {
        use mrml_kernel::PAGE_SIZE;
        if artifact_bytes == 0
            || artifact_bytes > IMAGE_START - ARENA_START
            || image_pages == 0
            || image_pages > ARENA_PAGES
        {
            return Err(anyhow!("application exceeds the reserved launch arena"));
        }
        let stack = (IMAGE_START + image_pages * PAGE_SIZE).max(0x00a2_8000);
        let tables = (stack + STACK_PAGES * PAGE_SIZE).max(0x00a3_0000);
        if tables + TABLE_PAGES * PAGE_SIZE > ARENA_START + ARENA_PAGES * PAGE_SIZE {
            return Err(anyhow!(
                "application regions exceed the reserved launch arena"
            ));
        }
        Ok(Self { stack, tables })
    }
}

#[derive(Clone, Copy)]
enum Role {
    Application,
    Service,
}

impl Role {
    fn class(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Service => "service",
        }
    }

    fn kind(self) -> ArtifactKind {
        match self {
            Self::Application => ArtifactKind::ApplicationImage,
            Self::Service => ArtifactKind::ServiceImage,
        }
    }

    fn envelope_limit(self) -> usize {
        let bytes = match self {
            Self::Application => MAX_APPLICATION_IMAGE_BYTES,
            Self::Service => MAX_SERVICE_IMAGE_BYTES,
        };
        SIGNED_ARTIFACT_OVERHEAD_BYTES + bytes as usize
    }
}

fn minimum(text: &str) -> Result<u64> {
    text.parse::<u64>()
        .ok()
        .filter(|n| *n != 0)
        .ok_or_else(|| anyhow!("task package and image version floors must be nonzero integers"))
}

pub(super) struct PackageInput<'a> {
    public: &'a str,
    minimum: u64,
    purpose: &'a str,
}

pub(super) fn application_input(args: &[Text]) -> Result<(&[Text], Option<PackageInput<'_>>)> {
    if args.get(9).map(Text::as_str) != Some("--application-package") {
        return Ok((args, None));
    }
    if args.len() != 13
        || !matches!(
            args[5].as_str(),
            "application-probe" | "application-aslr-probe" | "gui-application-probe"
        )
    {
        return Err(anyhow!(
            "application launch suffix: --application-package PACKAGE_ROOT PACKAGE_MINIMUM PURPOSE"
        ));
    }
    Ok((
        &args[..9],
        Some(PackageInput {
            public: &args[10],
            minimum: minimum(&args[11])?,
            purpose: &args[12],
        }),
    ))
}

impl PackageInput<'_> {
    fn open(&self, path: &str, expected_id: &str, role: Role) -> Result<Vector<u8>> {
        let root = read_file_bounded(self.public, LAMPORT_PUBLIC_KEY_BYTES)?;
        if root.len() != LAMPORT_PUBLIC_KEY_BYTES {
            return Err(anyhow!("invalid package root size"));
        }
        let bytes = read_file_bounded(path, MAX_BOOT_PACKAGE_BYTES)?;
        let package = parse(&bytes, true, true)
            .map_err(|error| anyhow!("task package rejected: {:?}", error))?;
        if package.key_id != Sha3_512::digest(&root)
            || package.id != expected_id
            || package.class != role.class()
        {
            return Err(anyhow!(
                "task package identity, class or selected root mismatch"
            ));
        }
        if package.version < self.minimum {
            return Err(anyhow!("task package version below selected floor"));
        }
        let payload = package
            .select(self.purpose, "x86_64")
            .map_err(|error| anyhow!("task package payload selection failed: {:?}", error))?;
        if payload.raw_len <= SIGNED_ARTIFACT_OVERHEAD_BYTES
            || payload.raw_len > role.envelope_limit()
        {
            return Err(anyhow!("task image exceeds its bounded envelope"));
        }
        let mut bundle = Vector::with_capacity(payload.raw_len)
            .map_err(|_| anyhow!("task envelope allocation failed"))?;
        bundle.resize(payload.raw_len, 0);
        payload
            .decode(&mut bundle)
            .map_err(|error| anyhow!("task payload decode failed: {:?}", error))?;
        Ok(bundle)
    }
}

pub(super) fn application_bundle(
    path: &str,
    expected_id: &str,
    input: Option<PackageInput<'_>>,
) -> Result<Vector<u8>> {
    match input {
        Some(input) => input.open(path, expected_id, Role::Application),
        None => Ok(read_file_bounded(path, Role::Application.envelope_limit())?),
    }
}

fn image<'a>(
    bundle: &'a [u8],
    public_path: &str,
    version: &str,
    role: Role,
) -> Result<VerifiedExecutable<'a>> {
    let public = read_file_bounded(public_path, LAMPORT_PUBLIC_KEY_BYTES)?;
    if public.len() != LAMPORT_PUBLIC_KEY_BYTES {
        return Err(anyhow!("invalid task image root size"));
    }
    let root = TrustRoot::new(role.kind(), Sha3_512::digest(&public), minimum(version)?);
    SignedArtifact::decode(bundle)
        .map_err(|error| anyhow!("task envelope rejected: {:?}", error))?
        .verify_executable(&root, role.kind())
        .map_err(|error| anyhow!("task signature or executable policy rejected: {:?}", error))
}

pub(super) fn application_image<'a>(
    bundle: &'a [u8],
    public: &str,
    version: &str,
) -> Result<VerifiedExecutable<'a>> {
    image(bundle, public, version, Role::Application)
}

/// Shares both verification stages with application launch; makes no
/// admission, task, mapping, endpoint or runnable state.
pub(super) fn verify_request(args: &[Text]) -> Result<bool> {
    if args.get(1).map(Text::as_str) != Some("--verify-task-package") {
        return Ok(false);
    }
    if args.len() != 10 {
        return Err(anyhow!(
            "--verify-task-package ROLE ID PURPOSE PACKAGE PACKAGE_ROOT PACKAGE_MINIMUM IMAGE_ROOT IMAGE_MINIMUM"
        ));
    }
    let role = match args[2].as_str() {
        "application" => Role::Application,
        "service" => Role::Service,
        _ => return Err(anyhow!("expected application or service task class")),
    };
    let input = PackageInput {
        public: &args[6],
        minimum: minimum(&args[7])?,
        purpose: &args[4],
    };
    let bytes = input.open(&args[5], &args[3], role)?;
    let executable = image(&bytes, &args[8], &args[9], role)?;
    mrml_runtime::mrml_println!(
        "task-package|status=PASS|class={}|id={}|image_version={}|mapped_image_bytes={}",
        role.class(),
        args[3],
        executable.artifact().version(),
        executable.image().image_size()
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_application_arena_preserves_small_layout_and_places_large_images() {
        use mrml_kernel::PAGE_SIZE;
        let small = PhysicalLayout::new(100_000, 5).unwrap();
        assert_eq!(
            (IMAGE_START, small.stack, small.tables),
            (0x00a2_0000, 0x00a2_8000, 0x00a3_0000)
        );
        let large = PhysicalLayout::new(IMAGE_START - ARENA_START, 25).unwrap();
        assert!(PhysicalLayout::new(IMAGE_START - ARENA_START + 1, 1).is_err());
        assert_eq!(large.stack, IMAGE_START + 25 * PAGE_SIZE);
        assert_eq!(large.tables, large.stack + STACK_PAGES * PAGE_SIZE);
        let limit = (ARENA_START + ARENA_PAGES * PAGE_SIZE - IMAGE_START) / PAGE_SIZE
            - STACK_PAGES
            - TABLE_PAGES;
        assert!(PhysicalLayout::new(1, limit).is_ok());
        for (envelope, pages) in [(1, limit + 1), (u64::MAX, 1), (1, u64::MAX), (1, 0), (0, 1)] {
            assert!(PhysicalLayout::new(envelope, pages).is_err());
        }
    }

    #[test]
    #[ignore = "requires the independently signed reader-scratch application package and its development public roots"]
    fn signed_reader_workspace_maps_private_rw_nx_apart_from_stack() {
        use mrml_kernel::{
            ApplicationLaunch, PAGE_SIZE, PhysAddr,
            arch::x86_64::{ApplicationAddressSpace, PageTableEntry},
        };
        use mrml_runtime::{environment_variable, join_path};
        let dir = environment_variable("MRML_READER_SCRATCH_PROFILE").unwrap();
        let package_root = join_path(&dir, "app-package.public");
        let pkg = PackageInput {
            public: &package_root,
            minimum: 1,
            purpose: "reader-scratch",
        };
        let bytes = application_bundle(
            &join_path(&dir, "application.mrp"),
            "org.mrml.app.isolation-probe",
            Some(pkg),
        )
        .unwrap();
        let exe = application_image(&bytes, &join_path(&dir, "application.public"), "1").unwrap();
        let image = exe.image();
        let pages = u64::from(image.image_size()).div_ceil(PAGE_SIZE);
        let layout = PhysicalLayout::new(bytes.len() as u64, pages).unwrap();
        let phys = |address| PhysAddr::new(address).unwrap();
        let stack_top = 0x0090_0000;
        let launch = ApplicationLaunch::new(
            phys(ARENA_START),
            bytes.len() as u64,
            phys(IMAGE_START),
            pages,
            image.image_base(),
            image.image_base() + u64::from(image.entry_rva()),
            phys(layout.stack),
            STACK_PAGES,
            stack_top,
            phys(layout.tables),
            TABLE_PAGES,
            exe.artifact().version(),
            *exe.artifact().digest(),
        )
        .unwrap();
        let space = ApplicationAddressSpace::<64>::from_handoff(launch, &exe, &[]).unwrap();
        let mut sections = (0..image.section_count())
            .map(|i| image.section(i).unwrap())
            .filter(|s| s.writable());
        let workspace = sections.next().unwrap();
        assert!(sections.next().is_none());
        assert_eq!(
            (workspace.virtual_size(), workspace.file_size()),
            (65536 + 128, 0)
        );
        assert!(workspace.readable() && !workspace.executable());
        let start = image.image_base() + u64::from(workspace.virtual_address());
        let scratch = space
            .mappings()
            .find(|m| m.virtual_start().get() == start)
            .unwrap();
        let stack = space
            .mappings()
            .find(|m| m.virtual_start().get() == stack_top - STACK_PAGES * PAGE_SIZE)
            .unwrap();
        assert_eq!(
            scratch.physical_start().get(),
            IMAGE_START + u64::from(workspace.virtual_address())
        );
        assert_eq!((scratch.pages(), stack.pages()), (17, STACK_PAGES));
        assert_eq!(stack.physical_start().get(), layout.stack);
        assert!(
            scratch.physical_start().get() + scratch.pages() * PAGE_SIZE
                <= stack.physical_start().get()
        );
        for m in [scratch, stack] {
            let permissions = m.permissions();
            assert!(
                permissions.user()
                    && permissions.writable()
                    && !permissions.executable()
                    && !permissions.device_memory()
            );
            assert_ne!(
                PageTableEntry::leaf(m.physical_start(), permissions)
                    .unwrap()
                    .bits()
                    >> 63,
                0
            );
        }
        assert!(space.mappings().all(|m| {
            !(m.virtual_start().get()..m.virtual_start().get() + m.pages() * PAGE_SIZE)
                .contains(&space.lower_guard())
        }));
        mrml_runtime::mrml_println!(
            "signed scratch: envelope_bytes={} image_pages={pages} scratch_physical={:#x} stack_physical={:#x} tables_physical={:#x}",
            bytes.len(),
            scratch.physical_start().get(),
            layout.stack,
            layout.tables
        );
    }

    #[test]
    fn package_inputs_are_explicit_and_only_for_application_modes() {
        let mut args = [
            "runner",
            "kernel",
            "pkg-root",
            "kernel-root",
            "1",
            "gui-application-probe",
            "app",
            "image-root",
            "1",
            "--application-package",
            "pkg-root",
            "2",
            "client",
        ]
        .map(Text::from);
        let (base, input) = application_input(&args).unwrap();
        assert_eq!(base.len(), 9);
        let input = input.unwrap();
        assert_eq!(
            (input.public, input.minimum, input.purpose),
            ("pkg-root", 2, "client")
        );
        assert!(application_input(&args[..9]).unwrap().1.is_none());
        assert!(application_input(&args[..12]).is_err());
        args[11] = Text::from("0");
        assert!(application_input(&args).is_err());
        args[11] = Text::from("2");
        args[5] = Text::from("service-probe");
        assert!(application_input(&args).is_err());
    }
}
