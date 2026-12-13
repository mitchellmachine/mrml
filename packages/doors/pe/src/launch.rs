//! Checked, data-only address description for the initial Windows console fixture.

use core::ops::Range;
use mrml_windows_compat::x64::InitialEntryStack;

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
}

/// A description of proposed addresses for one offline inspection.
#[derive(Debug, Eq, PartialEq)]
pub struct ConsoleLaunchImage {
    pub image: Range<u64>,
    pub entry: u64,
    pub stack: Range<u64>,
    pub entry_stack: Range<u64>,
}

impl ConsolePePlan<'_> {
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
        if image_base < stack.end && stack.start < image_end {
            return Err(ConsoleLaunchError::StackOverlapsImage);
        }
        Ok(ConsoleLaunchImage {
            image: image_base..image_end,
            entry,
            stack,
            entry_stack,
        })
    }
}
