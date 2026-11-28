use core::arch::x86_64::{__cpuid, __cpuid_count};

/// x86 hardware advertisement only. These flags do not indicate active
/// supervisor IBT, an installed shadow stack, or a protected guest.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CetCapabilities {
    pub indirect_branch_tracking: bool,
    pub shadow_stack: bool,
}

impl CetCapabilities {
    pub fn current() -> Self {
        if __cpuid(0).eax < 7 {
            return Self::default();
        }
        let leaf = __cpuid_count(7, 0);
        Self::from_leaf7(leaf.ecx, leaf.edx)
    }

    /// Decode CPUID leaf 7, subleaf 0, after checking that leaf 7 exists.
    pub const fn from_leaf7(ecx: u32, edx: u32) -> Self {
        Self {
            indirect_branch_tracking: edx & (1 << 20) != 0,
            shadow_stack: ecx & (1 << 7) != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cet_features_are_independent() {
        let ibt = CetCapabilities::from_leaf7(0, 1 << 20);
        assert!(ibt.indirect_branch_tracking && !ibt.shadow_stack);
        let shadow_stack = CetCapabilities::from_leaf7(1 << 7, 0);
        assert!(shadow_stack.shadow_stack && !shadow_stack.indirect_branch_tracking);
        assert_eq!(CetCapabilities::from_leaf7(1 << 20, 1 << 7), CetCapabilities::default());
    }
}
