//! Checked, data-only address description for the initial Windows console fixture.

pub use mrml_windows_compat::launch_layout::ApplicationLaunchLayout as ConsoleLaunchImage;
use mrml_windows_compat::x64::{
    CallFrame, CallOutcome, CallRefusal, ConsoleGuestBytes, ConsoleX64, InitialEntryStack,
    RefusalReason,
};

use super::{ConsolePageIntent, ConsolePeError, ConsolePePlan, ConsoleSectionIntent};

const IMAGE_BASE_ALIGNMENT: u64 = 64 * 1024;
const LOW_ADDRESS_LIMIT: u64 = 1 << 47;

#[derive(Debug, Eq, PartialEq)]
pub enum ConsoleLaunchError {
    Inspection(ConsolePeError),
    ImageRange,
    EntryAddress,
    EntryPageIntent,
    StackAddress,
    StackOverlapsImage,
    MainImageView,
}

/// A read-only main-image query admitted for one borrowed offline fixture.
pub struct ConsoleMainImageQuery<'a> {
    fixture: &'a ConsoleX64<'a>,
    layout: ConsoleLaunchImage,
    headers: &'a [u8],
}

impl ConsoleMainImageQuery<'_> {
    /// Models the NULL-name case against the exact admitted image header view.
    pub fn get_module_handle_w(
        &self,
        frame: CallFrame,
        memory: &ConsoleGuestBytes<'_>,
    ) -> Result<CallOutcome<'static>, CallRefusal> {
        self.fixture.check_read_only_call(frame, memory)?;
        if frame.rcx != 0 {
            return Err(CallRefusal {
                reason: RefusalReason::ModuleNameUnsupported,
                rax: Some(0),
            });
        }
        if !memory.matches_launch_view(&self.layout, self.headers) {
            return Err(CallRefusal {
                reason: RefusalReason::InvalidMainImageView,
                rax: Some(0),
            });
        }
        Ok(CallOutcome::Returned {
            rax: self.layout.image.start,
            stdout: None,
        })
    }
}

impl ConsolePePlan<'_> {
    /// Returns the checked file-backed header bytes at image RVA zero.
    pub fn main_image_headers(&self) -> &[u8] {
        &self.encoded()[..self.image.headers_size() as usize]
    }

    /// Admits the query for one synthetic fixture and its exact header view.
    pub fn bind_main_image_query<'a>(
        &'a self,
        fixture: &'a ConsoleX64<'a>,
        memory: &ConsoleGuestBytes<'_>,
        image_base: u64,
        proposed_entry: u64,
        proposed_rsp: u64,
    ) -> Result<ConsoleMainImageQuery<'a>, ConsoleLaunchError> {
        let initial_stack = memory
            .initial_entry_stack()
            .ok_or(ConsoleLaunchError::StackAddress)?;
        let layout =
            self.describe_launch(image_base, proposed_entry, proposed_rsp, &initial_stack)?;
        let headers = self.main_image_headers();
        if !memory.matches_launch_view(&layout, headers) {
            return Err(ConsoleLaunchError::MainImageView);
        }
        Ok(ConsoleMainImageQuery {
            fixture,
            layout,
            headers,
        })
    }

    /// Checks the proposed entry and stack against the inspected file and
    /// borrowed starting bytes. The addresses describe the low 48-bit
    /// fixture profile and do not select any host or guest mapping.
    pub fn describe_launch(
        &self,
        image_base: u64,
        proposed_entry: u64,
        proposed_rsp: u64,
        initial_stack: &InitialEntryStack<'_>,
    ) -> Result<ConsoleLaunchImage, ConsoleLaunchError> {
        let image_end = image_base
            .checked_add(u64::from(self.image_size()))
            .filter(|end| {
                image_base != 0
                    && image_base.is_multiple_of(IMAGE_BASE_ALIGNMENT)
                    && *end <= LOW_ADDRESS_LIMIT
            })
            .ok_or(ConsoleLaunchError::ImageRange)?;
        let refs = self
            .page_references()
            .map_err(ConsoleLaunchError::Inspection)?;
        let entry = image_base + u64::from(refs.entry.file_backed_rva.start);
        if proposed_entry != entry {
            return Err(ConsoleLaunchError::EntryAddress);
        }
        let intent = self
            .layout()
            .page_intent(refs.entry.page_rva)
            .map_err(|error| ConsoleLaunchError::Inspection(error.into()))?;
        if intent != ConsolePageIntent::Uniform(ConsoleSectionIntent::ReadExecute) {
            return Err(ConsoleLaunchError::EntryPageIntent);
        }
        let stack = initial_stack.window();
        let entry_stack = initial_stack.prefix();
        if stack.end > LOW_ADDRESS_LIMIT || proposed_rsp != entry_stack.start {
            return Err(ConsoleLaunchError::StackAddress);
        }
        let layout = ConsoleLaunchImage {
            image: image_base..image_end,
            entry,
            stack,
            entry_stack,
        };
        if layout.image_overlaps_stack() {
            return Err(ConsoleLaunchError::StackOverlapsImage);
        }
        Ok(layout)
    }
}
