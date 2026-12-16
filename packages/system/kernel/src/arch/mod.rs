pub mod x86_64;

/// Applicability of one erratum at the boundary being evaluated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErratumApplicability {
    Affected,
    Unaffected,
    Unknown,
}
