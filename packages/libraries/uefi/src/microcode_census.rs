//! Advisory EFI MP Services inventory. No AP starts or update authorization.

use crate::{BootServices, Guid, Status, SUCCESS};
use mrml_kernel::arch::x86_64::MAX_X86_64_CPUS;

const MP_SERVICES: Guid = Guid {
    data1: 0x3fdd_a605,
    data2: 0xa76e,
    data3: 0x4f46,
    data4: [0xad, 0x29, 0x12, 0xf4, 0x53, 0x1b, 0x3d, 0x08],
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Census {
    Unavailable,
    Incomplete,
    Observed,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessorInfo {
    id: u64,
    status: u32,
    location: [u32; 3],
    extended_location: [u32; 6],
}

const _: () = assert!(core::mem::size_of::<ProcessorInfo>() == 48);

#[repr(C)]
struct MpServices {
    get_count: unsafe extern "efiapi" fn(*const Self, *mut usize, *mut usize) -> Status,
    get_info: unsafe extern "efiapi" fn(*const Self, usize, *mut ProcessorInfo) -> Status,
    reserved_mutating_services: [usize; 4],
    who_am_i: unsafe extern "efiapi" fn(*const Self, *mut usize) -> Status,
}

/// The Intel topology leaves expose the full x2APIC ID in EDX. A legacy
/// eight-bit APIC ID cannot establish equality with the firmware identity.
fn intel_bsp_id(
    maximum_leaf: u32,
    mut read: impl FnMut(u32) -> core::arch::x86_64::CpuidResult,
) -> Option<u32> {
    for leaf in [0x1f, 0x0b] {
        if maximum_leaf < leaf {
            continue;
        }
        let result = read(leaf);
        let count = result.ebx & 0xffff;
        let level_type = (result.ecx >> 8) & 0xff;
        if count == 0 && level_type == 0 {
            continue;
        }
        return (count != 0 && level_type == 1 && result.ecx & 0xff == 0)
            .then_some(result.edx);
    }
    None
}

fn amd_family_19h_id(signature: u32, mut read: impl FnMut(u32) -> core::arch::x86_64::CpuidResult) -> Option<u32> {
    if signature & 0x0ff0_0f00 != 0x00a0_0f00
        || read(0x8000_0000).eax < 0x8000_001e
        || read(0x8000_0001).ecx & (1 << 22) == 0
    {
        return None;
    }
    let id = read(0x8000_001e).eax;
    // Zero cannot distinguish a genuine APIC ID zero from an unavailable ID.
    (id != 0).then_some(id)
}

fn executing_cpu_id() -> Option<u32> {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    let vendor = __cpuid(0);
    match (vendor.ebx, vendor.edx, vendor.ecx) {
        (0x756e6547, 0x49656e69, 0x6c65746e) => {
            intel_bsp_id(vendor.eax, |leaf| __cpuid_count(leaf, 0))
        }
        (0x68747541, 0x69746e65, 0x444d4163) if vendor.eax >= 1 => {
            amd_family_19h_id(__cpuid(1).eax, |leaf| __cpuid(leaf))
        }
        _ => None,
    }
}

fn complete_inventory(
    (total, enabled): (usize, usize),
    bsp: usize,
    bsp_id: u32,
    mut read: impl FnMut(usize) -> Option<ProcessorInfo>,
) -> bool {
    if total == 0 || total > MAX_X86_64_CPUS || enabled != total || bsp >= total {
        return false;
    }
    let mut ids = [0; MAX_X86_64_CPUS];
    let mut locations = [[0; 3]; MAX_X86_64_CPUS];
    for index in 0..total {
        let Some(info) = read(index) else {
            return false;
        };
        let expected_status = 0b110 | u32::from(index == bsp);
        if info.status != expected_status
            || ids[..index].contains(&info.id)
            || locations[..index].contains(&info.location)
            || (index == bsp && info.id != u64::from(bsp_id))
        {
            return false;
        }
        ids[index] = info.id;
        locations[index] = info.location;
    }
    true
}

/// # Safety
///
/// The caller must be the BSP with live Boot Services, and keep the
/// firmware protocol installed and valid throughout the observation.
pub unsafe fn observe(services: &BootServices) -> Census {
    let mut raw = core::ptr::null_mut();
    // SAFETY: caller guarantees live Boot Services and the output is writable.
    let status = unsafe {
        (services.locate_protocol)(&MP_SERVICES, core::ptr::null_mut(), &mut raw)
    };
    let mp = raw.cast::<MpServices>();
    if status != SUCCESS || mp.is_null() || !mp.is_aligned() {
        return Census::Unavailable;
    }
    let snapshot = || {
        let (mut total, mut enabled, mut bsp) = (0, 0, usize::MAX);
        // SAFETY: LocateProtocol returned the live matching protocol and outputs are writable.
        unsafe {
            if ((*mp).get_count)(mp, &mut total, &mut enabled) != SUCCESS
                || ((*mp).who_am_i)(mp, &mut bsp) != SUCCESS
            {
                return None;
            }
        }
        Some(((total, enabled), bsp))
    };
    let Some((count, bsp)) = snapshot() else {
        return Census::Incomplete;
    };
    let Some(bsp_id) = executing_cpu_id() else {
        return Census::Incomplete;
    };
    if !complete_inventory(count, bsp, bsp_id, |index| {
        let mut info = ProcessorInfo::default();
        // SAFETY: the index is in range and info is a writable standard-width record.
        let status = unsafe { ((*mp).get_info)(mp, index, &mut info) };
        (status == SUCCESS).then_some(info)
    }) || snapshot() != Some((count, bsp))
        || executing_cpu_id() != Some(bsp_id)
    {
        return Census::Incomplete;
    }
    Census::Observed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intel_identity_requires_a_full_topology_leaf_and_rejects_inconsistent_first_leaf() {
        use core::arch::x86_64::CpuidResult;
        let unsupported = CpuidResult { eax: 0, ebx: 0, ecx: 0, edx: 0 };
        let valid = CpuidResult { ebx: 2, ecx: 0x100, edx: 0x104, ..unsupported };
        assert_eq!(intel_bsp_id(0x1f, |leaf| {
            if leaf == 0x1f { unsupported } else { valid }
        }), Some(0x104));
        assert_eq!(intel_bsp_id(0x1f, |leaf| {
            assert_eq!(leaf, 0x1f);
            CpuidResult { ecx: 0x100, ..unsupported }
        }), None);
        assert_eq!(intel_bsp_id(1, |_| panic!("unsupported leaf read")), None);
    }

    #[test]
    fn amd_identity_checks_family_and_optional_leaf_before_reading_full_id() {
        use core::arch::x86_64::CpuidResult;
        let zero = CpuidResult { eax: 0, ebx: 0, ecx: 0, edx: 0 };
        let read = |leaf| match leaf {
            0x8000_0000 => CpuidResult { eax: 0x8000_001e, ..zero },
            0x8000_0001 => CpuidResult { ecx: 1 << 22, ..zero },
            0x8000_001e => CpuidResult { eax: 0x105, ..zero },
            _ => panic!("unexpected leaf"),
        };
        assert_eq!(amd_family_19h_id(0x00a0_0f10, read), Some(0x105));
        assert_eq!(amd_family_19h_id(0x00a0_0f10, |leaf| {
            if leaf == 0x8000_001e { zero } else { read(leaf) }
        }), None);
        assert_eq!(amd_family_19h_id(0x00b0_0f10, |_| panic!("wrong family")), None);
        assert_eq!(amd_family_19h_id(0x00a0_0f10, |leaf| match leaf {
            0x8000_0000 => read(leaf),
            0x8000_0001 => zero,
            _ => panic!("topology leaf read without feature"),
        }), None);
        assert_eq!(amd_family_19h_id(0x00a0_0f10, |leaf| {
            assert_eq!(leaf, 0x8000_0000);
            CpuidResult { eax: 0x8000_001d, ..zero }
        }), None);
    }

    #[test]
    fn mp_inventory_requires_unique_ids_and_all_processors_healthy_and_enabled() {
        let bsp = ProcessorInfo { id: 3, status: 7, ..ProcessorInfo::default() };
        let ap = ProcessorInfo { id: 9, status: 6, location: [0, 0, 1], ..ProcessorInfo::default() };
        let inventory = [bsp, ap];
        assert!(!complete_inventory((2, 2), 0, 3, |index| {
            Some(ProcessorInfo { location: bsp.location, ..inventory[index] })
        }));
        assert!(complete_inventory((2, 2), 0, 3, |index| Some(inventory[index])));
        assert!(!complete_inventory((2, 2), 0, 0x103, |index| Some(inventory[index])));
        assert!(!complete_inventory((2, 1), 0, 3, |_| panic!("disabled inventory was read")));
        assert!(!complete_inventory((2, 2), 1, 3, |index| Some(inventory[index])));
        assert!(!complete_inventory((2, 2), 0, 3, |index| (index == 0).then_some(bsp)));
        assert!(!complete_inventory((2, 2), 0, 3, |index| {
            Some(ProcessorInfo { id: bsp.id, ..inventory[index] })
        }));
    }
}
