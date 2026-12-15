//! Read-only composition of accepted PE metadata and caller-owned startup state.

use mrml_windows_compat::startup_session::StartupSession;

use crate::{ConsoleImportBinding, ConsoleImportSummary, ConsolePePlan, IMPORT_COUNT};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedConsolePlanError {
    ImageBytesMismatch,
}

/// Image-relative metadata paired with one borrowed hosted startup session.
///
/// The caller selects the session. This view carries no installed identity
/// or claim that the metadata was used to launch it.
pub struct HostedConsolePlan<'a> {
    image: &'a ConsolePePlan<'a>,
    startup: &'a StartupSession<'a>,
}

impl<'a> HostedConsolePlan<'a> {
    pub fn entry_rva(&self) -> u32 {
        self.image.entry_rva()
    }

    pub fn image_size(&self) -> u32 {
        self.image.image_size()
    }

    pub fn bindings(&self) -> &[ConsoleImportBinding; IMPORT_COUNT] {
        self.image.bindings()
    }

    /// Reports the accepted import profile and count for this paired image.
    pub fn import_summary(&self) -> ConsoleImportSummary {
        self.image.import_summary()
    }

    pub fn startup(&self) -> &StartupSession<'a> {
        self.startup
    }
}

impl ConsolePePlan<'_> {
    /// Pairs the accepted metadata with a hosted session only when the caller's
    /// selected payload exactly matches the inspected bytes.
    ///
    /// This comparison reads both loans and leaves their owners unchanged.
    pub fn bind_hosted_startup<'a>(
        &'a self,
        selected_image: &[u8],
        startup: &'a StartupSession<'a>,
    ) -> Result<HostedConsolePlan<'a>, HostedConsolePlanError> {
        if self.encoded() != selected_image {
            return Err(HostedConsolePlanError::ImageBytesMismatch);
        }
        Ok(HostedConsolePlan {
            image: self,
            startup,
        })
    }
}
