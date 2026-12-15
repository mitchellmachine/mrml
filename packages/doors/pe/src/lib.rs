//! Offline import plan for the first-party Windows console fixture.

#![no_std]
#![forbid(unsafe_code)]

use mrml_kernel::{PeError, PeFileInspection};
use mrml_windows_compat::{ConsoleImport, resolve_named_import};

mod hosted_startup;
mod launch;
mod layout;
mod page_references;
pub use hosted_startup::{HostedConsolePlan, HostedConsolePlanError};
pub use launch::{ConsoleLaunchError, ConsoleLaunchImage, ConsoleMainImageQuery, MAX_MODULE_FILE_NAME_UNITS};
pub use layout::{
    ConsoleCoverageKind, ConsolePageCoverageSpan, ConsolePageIntent, ConsolePeLayout,
    ConsoleSectionLayout,
};
pub use page_references::{
    ConsoleImportPage, ConsolePageSpan, ConsolePePageReferences, ConsoleSectionIntent,
};

pub const MAX_CONSOLE_PE_BYTES: u32 = 1024 * 1024;
const WINDOWS_CONSOLE: u16 = 3;
const DIRECTORY_COUNT: usize = 16;
const IMPORT_COUNT: usize = 3;
const DESCRIPTOR_BYTES: u32 = 20;
const THUNK_BYTES: u32 = 8;
const TABLE_BYTES: u32 = (IMPORT_COUNT as u32 + 1) * THUNK_BYTES;
const NAME_LIMIT: usize = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsolePeError {
    Layout(PeError),
    ImportShape,
    UnsupportedImport,
}

impl From<PeError> for ConsolePeError {
    fn from(error: PeError) -> Self {
        Self::Layout(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsoleImportBinding {
    pub iat_rva: u32,
    pub operation: ConsoleImport,
}

/// The accepted named-import profile of the offline Windows console fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleImportProfile {
    Kernel32NamedConsole,
}

/// Summary of an accepted import plan, with no reference to its image bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsoleImportSummary {
    pub profile: ConsoleImportProfile,
    pub import_count: usize,
}

/// The first local requirement that this plan cannot satisfy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsoleImportRefusal {
    pub index: usize,
}

/// An inert, image-bound plan. An IAT slot describes an RVA, never a host
/// pointer or proof that it is authorized to map or execute the image.
pub struct ConsolePePlan<'a> {
    encoded: &'a [u8],
    image: PeFileInspection<'a>,
    iat_rva: u32,
    bindings: [ConsoleImportBinding; IMPORT_COUNT],
}

impl<'a> ConsolePePlan<'a> {
    pub fn from_bytes(encoded: &'a [u8]) -> Result<Self, ConsolePeError> {
        let image = PeFileInspection::parse(encoded, MAX_CONSOLE_PE_BYTES)?;
        let mut bindings = [None; IMPORT_COUNT];
        let iat_rva = inspect_named_imports::<NAME_LIMIT>(&image, |module, name, iat_rva| {
            let operation =
                resolve_named_import(module, name).ok_or(ConsolePeError::UnsupportedImport)?;
            let index = match operation {
                ConsoleImport::GetStdHandle => 0,
                ConsoleImport::WriteFile => 1,
                ConsoleImport::ExitProcess => 2,
            };
            if bindings[index]
                .replace(ConsoleImportBinding { iat_rva, operation })
                .is_some()
            {
                return Err(ConsolePeError::UnsupportedImport);
            }
            Ok(())
        })?;
        let [Some(stdout), Some(write), Some(exit)] = bindings else {
            return Err(ConsolePeError::UnsupportedImport);
        };

        Ok(Self {
            encoded,
            image,
            iat_rva,
            bindings: [stdout, write, exit],
        })
    }

    pub const fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    pub const fn entry_rva(&self) -> u32 {
        self.image.entry_rva()
    }

    pub const fn image_size(&self) -> u32 {
        self.image.image_size()
    }

    pub const fn bindings(&self) -> &[ConsoleImportBinding; IMPORT_COUNT] {
        &self.bindings
    }

    pub const fn import_summary(&self) -> ConsoleImportSummary {
        ConsoleImportSummary {
            profile: ConsoleImportProfile::Kernel32NamedConsole,
            import_count: self.bindings.len(),
        }
    }

    /// Checks local requirements in order as (module, function) byte names.
    ///
    /// An empty list has no requirements. Refusal identifies the first
    /// unmet request index. The check only reads this plan's bindings.
    pub fn check_named_imports(
        &self,
        requested: &[(&[u8], &[u8])],
    ) -> Result<(), ConsoleImportRefusal> {
        for (index, &(module, function)) in requested.iter().enumerate() {
            if !resolve_named_import(module, function).is_some_and(|operation| {
                self.bindings
                    .iter()
                    .any(|binding| binding.operation == operation)
            }) {
                return Err(ConsoleImportRefusal { index });
            }
        }
        Ok(())
    }
}

fn inspect_named_imports<'a, const LIMIT: usize>(
    image: &PeFileInspection<'a>,
    mut visit: impl FnMut(&'a [u8], &'a [u8], u32) -> Result<(), ConsolePeError>,
) -> Result<u32, ConsolePeError> {
    let [(imports, imports_size), (iat, iat_size)] = console_directories(image)?;
    if imports_size != 2 * DESCRIPTOR_BYTES
        || iat_size != TABLE_BYTES
        || !imports.is_multiple_of(4)
        || !iat.is_multiple_of(THUNK_BYTES)
    {
        return Err(ConsolePeError::ImportShape);
    }

    let descriptors = image.read_only_data(imports, imports_size)?;
    let [
        lookup,
        timestamp,
        forwarder,
        module_name,
        first_thunk,
        terminator @ ..,
    ] = descriptors.as_chunks::<4>().0
    else {
        return Err(ConsolePeError::ImportShape);
    };
    let lookup = u32::from_le_bytes(*lookup);
    if *timestamp != [0; 4]
        || *forwarder != [0; 4]
        || u32::from_le_bytes(*first_thunk) != iat
        || terminator.iter().any(|word| *word != [0; 4])
        || !lookup.is_multiple_of(THUNK_BYTES)
    {
        return Err(ConsolePeError::ImportShape);
    }
    let lookup_data = image.read_only_data(lookup, TABLE_BYTES)?;
    require_disjoint(lookup, TABLE_BYTES, iat)?;
    let address_data = image.read_only_data(iat, TABLE_BYTES)?;
    let (thunks, remainder) = lookup_data.as_chunks::<8>();
    if !remainder.is_empty() || thunks[IMPORT_COUNT] != [0; 8] || lookup_data != address_data {
        return Err(ConsolePeError::ImportShape);
    }

    let module_rva = u32::from_le_bytes(*module_name);
    let module = read_name::<NAME_LIMIT>(image, module_rva, 0, iat)?;
    for (slot, thunk) in thunks[..IMPORT_COUNT].iter().enumerate() {
        // The high bit marks ordinal imports. Named entries are 32-bit
        // RVAs, with an aligned 16-bit hint before the ASCII name.
        let name = u32::try_from(u64::from_le_bytes(*thunk))
            .ok()
            .filter(|rva| *rva != 0 && rva.is_multiple_of(2))
            .ok_or(ConsolePeError::UnsupportedImport)?;
        let name = read_name::<LIMIT>(image, name, 2, iat)?;
        visit(module, name, iat + slot as u32 * THUNK_BYTES)?;
    }
    Ok(iat)
}

fn console_directories(image: &PeFileInspection<'_>) -> Result<[(u32, u32); 2], ConsolePeError> {
    let directories = image.data_directories();
    if image.is_dll()
        || image.subsystem() != WINDOWS_CONSOLE
        || directories.len() != DIRECTORY_COUNT
    {
        return Err(ConsolePeError::ImportShape);
    }

    let mut entries = [(0, 0); DIRECTORY_COUNT];
    for (index, entry) in directories.enumerate() {
        // Debug, exception, relocation and load-config records are checked
        // as data. Doors does not activate those facilities.
        if !matches!(index, 1 | 3 | 5 | 6 | 10 | 12) && entry != (0, 0) {
            return Err(ConsolePeError::ImportShape);
        }
        entries[index] = entry;
    }
    let imports = entries[1];
    let iat = entries[12];
    let iat_end = iat
        .0
        .checked_add(iat.1)
        .ok_or(ConsolePeError::ImportShape)?;
    for (index, (rva, size)) in entries.into_iter().enumerate() {
        if (rva, size) == (0, 0) && !matches!(index, 1 | 12) {
            continue;
        }
        let end = rva
            .checked_add(size)
            .filter(|_| size != 0)
            .ok_or(ConsolePeError::ImportShape)?;
        image.read_only_data(rva, size)?;
        if index != 12 && rva < iat_end && iat.0 < end {
            return Err(ConsolePeError::ImportShape);
        }
    }
    if image.relocations_overlap(iat.0..iat_end)? {
        return Err(ConsolePeError::ImportShape);
    }
    Ok([imports, iat])
}

fn read_name<'a, const LIMIT: usize>(
    image: &PeFileInspection<'a>,
    rva: u32,
    prefix: usize,
    iat: u32,
) -> Result<&'a [u8], ConsolePeError> {
    let tail = image.read_only_tail(rva)?;
    let name = tail.get(prefix..).ok_or(ConsolePeError::ImportShape)?;
    let len = name
        .iter()
        .take(LIMIT + 1)
        .position(|byte| *byte == 0)
        .ok_or(ConsolePeError::UnsupportedImport)?;
    require_disjoint(rva, (prefix + len + 1) as u32, iat)?;
    Ok(&name[..len])
}

fn require_disjoint(rva: u32, size: u32, iat: u32) -> Result<(), ConsolePeError> {
    let end = rva.checked_add(size).ok_or(ConsolePeError::ImportShape)?;
    // read_only_data has already validated the IAT's full extent.
    if rva < iat + TABLE_BYTES && iat < end {
        return Err(ConsolePeError::ImportShape);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
