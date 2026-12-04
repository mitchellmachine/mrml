#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CodegenOptions {
    pub overflow_checks: bool,
}

impl CodegenOptions {
    pub const CHECKED: Self = Self {
        overflow_checks: true,
    };
    pub const WRAPPING: Self = Self {
        overflow_checks: false,
    };
}
