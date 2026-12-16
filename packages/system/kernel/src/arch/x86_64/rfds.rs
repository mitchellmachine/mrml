//! Pure RFDS applicability for the reviewed hybrid Alder Lake-U signature.

use super::super::ErratumApplicability;

const INTEL: [u8; 12] = *b"GenuineIntel";
const RFDS_NO: u64 = 1 << 27;
const RFDS_CLEAR: u64 = 1 << 28;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntelCoreType {
    Core,
    Atom,
}

/// Observations supplied by a collector for one logical CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RfdsCpuEvidence {
    pub vendor: [u8; 12],
    pub family: u16,
    pub model: u8,
    pub stepping: u8,
    pub hybrid: bool,
    pub core_type: Option<IntelCoreType>,
    pub microcode: Option<u32>,
    pub arch_capabilities: Option<u64>,
    pub verified_native: bool,
}

/// Evaluate only the reviewed hybrid family 06h, model 9Ah, stepping 4.
/// The caller must verify same-CPU provenance before setting `verified_native`.
pub fn intel_alder_lake_u_rfds(cpu: RfdsCpuEvidence) -> ErratumApplicability {
    use ErratumApplicability::{Affected, Unaffected, Unknown};

    if !cpu.verified_native
        || cpu.vendor != INTEL
        || (cpu.family, cpu.model, cpu.stepping) != (6, 0x9a, 4)
        || !cpu.hybrid
        || !cpu.microcode.is_some_and(|revision| revision != 0)
    {
        return Unknown;
    }
    let (Some(core), Some(bits)) = (cpu.core_type, cpu.arch_capabilities) else {
        return Unknown;
    };
    match bits & (RFDS_NO | RFDS_CLEAR) {
        RFDS_NO => Unaffected,
        0 | RFDS_CLEAR if core == IntelCoreType::Atom => Affected,
        _ => Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ErratumApplicability::{Affected, Unaffected, Unknown};
    use IntelCoreType::{Atom, Core};

    #[test]
    fn alder_lake_u_rfds_distinguishes_hybrid_core_and_missing_evidence() {
        let cpu = RfdsCpuEvidence {
            vendor: INTEL,
            family: 6,
            model: 0x9a,
            stepping: 4,
            hybrid: true,
            core_type: Some(Atom),
            microcode: Some(1),
            arch_capabilities: Some(0),
            verified_native: true,
        };
        for (core, bits, expected) in [
            (Atom, 0, Affected),
            (Atom, RFDS_CLEAR, Affected),
            (Atom, RFDS_NO, Unaffected),
            (Atom, RFDS_NO | RFDS_CLEAR, Unknown),
            (Core, 0, Unknown),
            (Core, RFDS_CLEAR, Unknown),
            (Core, RFDS_NO, Unaffected),
            (Core, RFDS_NO | RFDS_CLEAR, Unknown),
        ] {
            let sample = RfdsCpuEvidence {
                core_type: Some(core),
                arch_capabilities: Some(bits),
                ..cpu
            };
            assert_eq!(intel_alder_lake_u_rfds(sample), expected);
        }

        let immunity = RfdsCpuEvidence {
            arch_capabilities: Some(RFDS_NO),
            ..cpu
        };
        for unavailable in [
            RfdsCpuEvidence {
                hybrid: false,
                ..immunity
            },
            RfdsCpuEvidence {
                stepping: 5,
                ..immunity
            },
            RfdsCpuEvidence {
                core_type: None,
                ..immunity
            },
            RfdsCpuEvidence {
                microcode: None,
                ..immunity
            },
            RfdsCpuEvidence {
                microcode: Some(0),
                ..immunity
            },
            RfdsCpuEvidence {
                arch_capabilities: None,
                ..immunity
            },
            RfdsCpuEvidence {
                vendor: *b"AuthenticAMD",
                ..immunity
            },
            RfdsCpuEvidence {
                verified_native: false,
                ..immunity
            },
        ] {
            assert_eq!(intel_alder_lake_u_rfds(unavailable), Unknown);
        }
    }
}
