#![no_std]
#![cfg_attr(not(test), no_main)]

#[cfg(test)]
extern crate std;

use mrml_error::{Result, anyhow};
use mrml_runtime::{
    MappedFile, Text, Vector, canonical_path, join_path, mrml_println as println, parent_path,
};
use mrml_rustc::pipeline::{
    DeclarationNamespace, HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES, HostedImportGroupCheck,
    HostedPackageCheck, HostedPackageCheckError, HostedThreeSiblingCheck, RootImportGroupError,
    RootTypeExportError, SourceAssociation,
};
#[cfg(test)]
use mrml_rustc::{PeImportTarget, compile_source_function_with_options};
use mrml_rustc::{
    CodegenOptions, CoffObjectSymbolKind, CoffSectionIdentity, CoffShortImportKind,
    CoffTextComdatSelection, CompileError, CompileErrorKind, ElfSelectedDefinitions,
    ElfSelectedObject, ElfSelectedRelocations, ElfSelectedSections, ExternalRecord,
    ExternalUnitEnum, ExternalUsizeConstant, HostedTargetOs, HostedTypeImports, LinkDefinition,
    LinkDefinitionTarget, LinkInput, LinkRelocation, LinkRelocationTarget, MAX_ARCHIVE_MEMBERS,
    MAX_ARCHIVE_SYMBOLS, MAX_HOSTED_EXTERNAL_CONSTANTS, MAX_HOSTED_EXTERNAL_ENUMS, MAX_HOSTED_EXTERNAL_RECORDS,
    MAX_LINK_DEFINITIONS, MAX_LINK_FRAGMENTS,
    MAX_LINK_INPUTS,
    MAX_LINK_RELOCATIONS, MAX_PE_READONLY_RELOCATIONS, MAX_PE_RUNTIME_FUNCTIONS, ObjectFormat,
    PeDataKind, PeImageRelativeTarget, PeReadonlyAbsoluteRelocation, PeRuntimeFunction,
    PeWritableData, PeWritableRelocation, PeWritableRelocationTarget, SourceFeatures,
    TargetLayout,
    compile_hosted_source_function_with_imports, decode_unix_archive,
    decode_x86_64_coff_readonly_absolute_relocations_with_section_identities_from_inventory,
    decode_x86_64_coff_runtime_functions_with_section_identities,
    decode_x86_64_coff_section_identity_readonly_fragment,
    decode_x86_64_coff_short_import_with_alias,
    decode_x86_64_coff_text_fragment_with_section_identities_from_inventory,
    decode_x86_64_coff_writable_data_fragment_with_section_identities,
    decode_x86_64_elf_selected_definitions_from_sections,
    decode_x86_64_elf_selected_relocations_from_sections, decode_x86_64_elf_selected_sections,
    decode_x86_64_elf_with_definitions, inventory_x86_64_coff_comdat_sections,
    inventory_x86_64_coff_symbols, inventory_x86_64_elf_symbols,
    link_x86_64_elf_selected_process_executable,
    link_x86_64_pe_with_data_unwind_and_readonly_relocations_into_with_linked_scratch,
    select_ordered_static_link_members, select_x86_64_elf_link_sections_detailed,
    x86_64_coff_section_identity_readonly_fragment_count, x86_64_coff_short_import,
    x86_64_coff_text_fragment_comdat_selection_from_inventory, x86_64_coff_text_fragment_count,
    x86_64_coff_writable_section_count,
};

#[cfg_attr(test, allow(dead_code))]
const MAX_SOURCE_BYTES: usize = 1024 * 1024;
// Retain the combined source budget of the former eight-enum, nine-record limits.
#[cfg_attr(test, allow(dead_code))]
const MAX_EXTERNAL_TYPE_SOURCE_BYTES: usize = 17 * MAX_SOURCE_BYTES;
#[cfg_attr(test, allow(dead_code))]
const MAX_OBJECT_BYTES: usize = 4096;
#[cfg_attr(test, allow(dead_code))]
const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
#[cfg_attr(test, allow(dead_code))]
const MAX_CODE_BYTES: usize = 4 * 1024;
#[cfg_attr(test, allow(dead_code))]
const MAX_ITEMS: usize = 64;
#[cfg_attr(test, allow(dead_code))]
const MAX_PARAMETERS: usize = 16;
#[cfg_attr(test, allow(dead_code))]
const MAX_CONSTANTS: usize = 64;
#[cfg_attr(test, allow(dead_code))]
const MAX_EXPRESSION_NODES: usize = 256;
#[cfg_attr(test, allow(dead_code))]
const MAX_PE_LINKED_BYTES: usize = 4 * 1024 * 1024;
#[cfg_attr(test, allow(dead_code))]
const MAX_ELF_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
#[cfg_attr(test, allow(dead_code))]
const MAX_EXECUTABLE_BYTES: usize = 3 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EmitKind {
    Object(ObjectFormat),
    Pe,
    ElfExecutable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeCapacityTier {
    Tiny,
    Small,
    Medium,
    Large,
    Maximum,
}

struct LinkObjectRefs<'a> {
    bytes: Vector<&'a [u8]>,
    archive_group: Vector<u16>,
    archive_member: Vector<u16>,
    import_alias: Vector<Option<&'a str>>,
    archive_indexed: Vector<bool>,
}

enum LinkFile {
    Mapped(MappedFile),
    Buffered(Vector<u8>),
}

struct SelectedThinMember {
    member_index: usize,
    file: MappedFile,
}

impl AsRef<[u8]> for LinkFile {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Mapped(file) => file.as_ref(),
            Self::Buffered(bytes) => bytes,
        }
    }
}

struct DecodedLinkInputs<'data, 'relocations, 'definitions> {
    inputs: Vector<LinkInput<'data, 'relocations, 'definitions>>,
    archive_group: Vector<u16>,
    archive_member: Vector<u16>,
    source_object: Vector<usize>,
    comdat_selection: Vector<CoffTextComdatSelection>,
}

struct SelectedLinkInputs<'data, 'relocations, 'definitions> {
    inputs: Vector<LinkInput<'data, 'relocations, 'definitions>>,
    archive_group: Vector<u16>,
    archive_member: Vector<u16>,
    source_object: Vector<usize>,
    comdat_selection: Vector<CoffTextComdatSelection>,
    section_rebindings: Vector<CoffSectionRebinding>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CoffSectionRebinding {
    discarded: CoffSectionIdentity,
    selected: CoffSectionIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CoffWeakAlias<'a> {
    alias: &'a str,
    fallback: &'a str,
}

fn pe_profile_name_input_order(symbol: &str) -> u8 {
    match symbol {
        "NamesStart" => 1,
        ".lprfn$M" => 2,
        "NamesEnd" => 3,
        _ => 0,
    }
}

fn order_selected_pe_profile_name_inputs(selected: &mut SelectedLinkInputs<'_, '_, '_>) {
    for index in 1..selected.inputs.len() {
        let selected_order = pe_profile_name_input_order(selected.inputs[index].symbol);
        let mut position = index;
        while position > 0
            && pe_profile_name_input_order(selected.inputs[position - 1].symbol) > selected_order
        {
            selected.inputs.swap(position - 1, position);
            selected.archive_group.swap(position - 1, position);
            selected.archive_member.swap(position - 1, position);
            selected.source_object.swap(position - 1, position);
            selected.comdat_selection.swap(position - 1, position);
            position -= 1;
        }
    }
}

fn resolve_duplicate_coff_definition(
    earlier: LinkInput<'_, '_, '_>,
    earlier_selection: CoffTextComdatSelection,
    current: LinkInput<'_, '_, '_>,
    current_selection: CoffTextComdatSelection,
) -> Option<(CoffTextComdatSelection, bool)> {
    let mut effective_selection = earlier_selection;
    let mut replace = false;
    let (earlier_payload, current_payload) = match (earlier.symbol_target, current.symbol_target) {
        (LinkDefinitionTarget::Text(0), LinkDefinitionTarget::Text(0)) => {
            (earlier.text, current.text)
        }
        (LinkDefinitionTarget::ReadonlyData(0), LinkDefinitionTarget::ReadonlyData(0)) => {
            (earlier.readonly_data, current.readonly_data)
        }
        _ => return None,
    };
    let compatible = match (earlier_selection, current_selection) {
        (CoffTextComdatSelection::Any, CoffTextComdatSelection::Any) => true,
        (CoffTextComdatSelection::SameSize, CoffTextComdatSelection::SameSize)
        | (CoffTextComdatSelection::Any, CoffTextComdatSelection::SameSize)
        | (CoffTextComdatSelection::SameSize, CoffTextComdatSelection::Any) => {
            effective_selection = CoffTextComdatSelection::SameSize;
            earlier_payload.len() == current_payload.len()
        }
        (CoffTextComdatSelection::ExactMatch, CoffTextComdatSelection::ExactMatch) => {
            earlier_payload == current_payload
        }
        (CoffTextComdatSelection::Largest, CoffTextComdatSelection::Largest)
        | (CoffTextComdatSelection::Any, CoffTextComdatSelection::Largest)
        | (CoffTextComdatSelection::Largest, CoffTextComdatSelection::Any) => {
            effective_selection = CoffTextComdatSelection::Largest;
            replace = current_payload.len() > earlier_payload.len();
            true
        }
        _ => false,
    };
    compatible.then_some((effective_selection, replace))
}

fn typed_coff_input_section(
    input: LinkInput<'_, '_, '_>,
) -> Result<Option<(CoffSectionIdentity, bool)>> {
    let mut typed = None;
    for definition in core::iter::once(LinkDefinition {
        symbol: input.symbol,
        target: input.symbol_target,
    })
    .chain(input.additional_definitions.iter().copied())
    {
        let candidate = match definition.target {
            LinkDefinitionTarget::CoffTextSection { identity, .. } => Some((identity, true)),
            LinkDefinitionTarget::CoffSection { identity, .. } => Some((identity, false)),
            _ => None,
        };
        let Some(candidate) = candidate else {
            continue;
        };
        if typed.replace(candidate).is_some() {
            return Err(anyhow!("link input defines multiple typed COFF sections"));
        }
    }
    Ok(typed)
}

fn record_coff_section_rebinding(
    rebindings: &mut Vector<CoffSectionRebinding>,
    earlier: LinkInput<'_, '_, '_>,
    current: LinkInput<'_, '_, '_>,
    replace: bool,
) -> Result<()> {
    let Some((earlier_identity, earlier_is_text)) = typed_coff_input_section(earlier)? else {
        return Ok(());
    };
    let Some((current_identity, current_is_text)) = typed_coff_input_section(current)? else {
        return Ok(());
    };
    if earlier_is_text != current_is_text {
        return Err(anyhow!(
            "duplicate COFF definitions use incompatible typed section kinds"
        ));
    }
    let (discarded, selected) = if replace {
        (earlier_identity, current_identity)
    } else {
        (current_identity, earlier_identity)
    };
    if discarded == selected {
        return Ok(());
    }
    for rebinding in rebindings.iter_mut() {
        if rebinding.selected == discarded {
            rebinding.selected = selected;
        }
    }
    if let Some(existing) = rebindings
        .iter()
        .find(|rebinding| rebinding.discarded == discarded)
    {
        if existing.selected != selected {
            return Err(anyhow!("conflicting selected COFF section rebinding"));
        }
        return Ok(());
    }
    rebindings
        .try_push(CoffSectionRebinding {
            discarded,
            selected,
        })
        .map_err(|_| anyhow!("selected COFF section rebinding capacity exceeded"))
}

// The fixed-capacity parser intentionally keeps its arenas on the stack. The
// Windows PE default is too small for debug builds at the public driver limits.
#[cfg(windows)]
#[used]
#[unsafe(link_section = ".drectve")]
static WINDOWS_STACK_RESERVE: [u8; 16] = *b"/STACK:33554432 ";

#[cfg_attr(test, allow(dead_code))]
fn application_main() -> Result<()> {
    let arguments = mrml_runtime::command_arguments();
    match arguments.get(1).map(|mode| mode.as_str()) {
        Some(mode @ ("--inspect-source" | "--inspect-source-json")) => {
            let output = if mode == "--inspect-source" {
                SourceInspectionOutput::Text
            } else {
                SourceInspectionOutput::Json
            };
            let arguments = mrml_runtime::command_arguments_preserving_empty();
            if arguments.get(1).map(|argument| argument.as_str()) != Some(mode) {
                return Err(anyhow!("{}", SOURCE_INSPECTION_USAGE));
            }
            return inspect_source(&arguments[2..], output);
        }
        Some("--check-source-set") => {
            let arguments = mrml_runtime::command_arguments_preserving_empty();
            if arguments.get(1).map(Text::as_str) != Some("--check-source-set") {
                return Err(anyhow!("{}", SOURCE_SET_CHECK_USAGE));
            }
            if arguments.get(2).map(Text::as_str) == Some("--consumer") {
                let output = check_hosted_consumer_source_set(&arguments[2..], |path, limit| {
                    mrml_runtime::read_file_text_bounded(path, limit).map_err(Into::into)
                })?;
                return mrml_runtime::write_stdout(format_args!("{}", output.as_str()))
                    .map_err(|_| anyhow!("could not write source import check result"));
            }
            let (unit, item) = check_hosted_source_set(&arguments[2..], |path, limit| {
                mrml_runtime::read_file_text_bounded(path, limit).map_err(Into::into)
            })?;
            return mrml_runtime::write_stdout(format_args!("checked sibling unit {unit} item {item}\n"))
                .map_err(|_| anyhow!("could not write source check result"));
        }
        Some("--inspect-source-set-json") => {
            let arguments = mrml_runtime::command_arguments_preserving_empty();
            return inspect_source_set_json(
                &arguments[2..],
                |request, prefix| inspect_source_json_file_with(request, true, prefix),
                write_source_inspection_json,
            );
        }
        Some("--inspect-sources-json") => {
            let arguments = mrml_runtime::command_arguments_preserving_empty();
            return inspect_sources_json(
                &arguments[2..],
                inspect_source_json_file,
                write_source_inspection_json,
            );
        }
        Some(mode @ ("--link-coff" | "--link-elf"))
            if arguments.len() >= 7
                && arguments[arguments.len() - 4] == "--entry"
                && arguments[arguments.len() - 2] == "-o" =>
        {
            let format = if mode == "--link-coff" {
                ObjectFormat::Coff
            } else {
                ObjectFormat::Elf64
            };
            let output = &arguments[arguments.len() - 1];
            if mrml_runtime::path_exists(output) {
                return Err(anyhow!("refusing to overwrite compiler output"));
            }
            let entry = &arguments[arguments.len() - 3];
            let objects = read_link_objects(&arguments[2..arguments.len() - 4], format, entry)?;
            let object_refs = link_object_refs(&objects, format, entry)?;
            return match format {
                ObjectFormat::Coff => write_linked_pe(
                    &object_refs.bytes,
                    &object_refs.archive_group,
                    &object_refs.archive_member,
                    &object_refs.import_alias,
                    &object_refs.archive_indexed,
                    entry,
                    output,
                ),
                ObjectFormat::Elf64 => write_linked_elf(
                    &object_refs.bytes,
                    &object_refs.archive_group,
                    &object_refs.archive_member,
                    entry,
                    output,
                ),
            };
        }
        _ => {}
    }
    let (arguments, target_os) = match &arguments[..] {
        [arguments @ .., option, os] if option == "--target-os" => (arguments, Some(os.as_str())),
        arguments => (arguments, None),
    };
    let mut arguments = arguments;
    let mut external_enums = Vector::new();
    let mut external_records = Vector::new();
    let mut external_constants = Vector::new();
    while let [remaining @ .., option, declaration] = arguments {
        let (inputs, limit) = match option.as_str() {
            "--extern-enum" => (&mut external_enums, MAX_HOSTED_EXTERNAL_ENUMS),
            "--extern-record" => (&mut external_records, MAX_HOSTED_EXTERNAL_RECORDS),
            "--extern-const" => (&mut external_constants, MAX_HOSTED_EXTERNAL_CONSTANTS),
            _ => break,
        };
        let binding = declaration.split_once('=')
            .filter(|(name, path)| !name.is_empty() && !name.starts_with('-') && !path.is_empty())
            .ok_or_else(|| anyhow!("expected {option} CRATE=PATH"))?;
        if inputs.len() == limit {
            return Err(anyhow!("too many {} declarations (maximum {})", option, limit));
        }
        if inputs.contains(&binding) {
            return Err(anyhow!("duplicate {option} declaration"));
        }
        inputs.try_push(binding).map_err(|_| anyhow!("could not allocate {option} input"))?;
        arguments = remaining;
    }
    external_enums.reverse();
    external_records.reverse();
    external_constants.reverse();
    if arguments.len() < 8 || arguments[1] != "--emit" || arguments[3] != "--function" {
        return Err(anyhow!(
            "usage: mrml-rustc --emit elf64|coff|pe|elf-executable --function NAME [-C overflow-checks=yes|no] INPUT -o OUTPUT [--extern-enum CRATE=PATH]... [--extern-record CRATE=PATH]... [--extern-const CRATE=PATH]... [--target-os linux|windows]; or mrml-rustc --link-coff|--link-elf INPUT... --entry NAME -o OUTPUT"
        ));
    }
    let emit = parse_emit_kind(&arguments[2])?;
    let function = &arguments[4];
    let (options, input, output) = match arguments.len() {
        8 if arguments[6] == "-o" => (CodegenOptions::CHECKED, &arguments[5], &arguments[7]),
        9 if arguments[7] == "-o" => {
            let option = arguments[5]
                .strip_prefix("-C")
                .ok_or_else(|| anyhow!("expected -Coverflow-checks=yes|no"))?;
            (parse_codegen_options(option)?, &arguments[6], &arguments[8])
        }
        10 if arguments[5] == "-C" && arguments[8] == "-o" => (
            parse_codegen_options(&arguments[6])?,
            &arguments[7],
            &arguments[9],
        ),
        _ => {
            return Err(anyhow!(
                "usage: mrml-rustc --emit elf64|coff|pe|elf-executable --function NAME [-C overflow-checks=yes|no] INPUT -o OUTPUT [--extern-enum CRATE=PATH]... [--extern-record CRATE=PATH]... [--extern-const CRATE=PATH]... [--target-os linux|windows]; or mrml-rustc --link-coff|--link-elf INPUT... --entry NAME -o OUTPUT"
            ));
        }
    };
    if mrml_runtime::path_exists(output) {
        return Err(anyhow!("refusing to overwrite compiler output"));
    }
    let object_format = match emit {
        EmitKind::Object(format) => format,
        EmitKind::Pe => ObjectFormat::Coff,
        EmitKind::ElfExecutable => ObjectFormat::Elf64,
    };
    let target = match (target_os, object_format) {
        (None, _) => TargetLayout::X86_64,
        (Some("windows"), ObjectFormat::Coff) => {
            TargetLayout::hosted_x86_64(HostedTargetOs::Windows)
        }
        (Some("linux"), ObjectFormat::Elf64) => TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
        (Some("linux" | "windows"), _) => {
            return Err(anyhow!(
                "use linux with ELF output or windows with PE/COFF output"
            ));
        }
        (Some(_), _) => return Err(anyhow!("target OS must be linux or windows")),
    };
    let source = mrml_runtime::read_file_text_bounded(input, MAX_SOURCE_BYTES)?;
    let mut remaining_type_bytes = MAX_EXTERNAL_TYPE_SOURCE_BYTES;
    let enum_sources = read_external_type_sources(&external_enums, &mut remaining_type_bytes)?;
    let unit_enums = parse_external_declarations(
        &external_enums, &enum_sources, target, ExternalUnitEnum::parse_hosted,
    )?;
    let record_sources = read_external_type_sources(&external_records, &mut remaining_type_bytes)?;
    let records = parse_external_declarations(
        &external_records, &record_sources, target, ExternalRecord::parse,
    )?;
    let constant_sources = read_external_type_sources(&external_constants, &mut remaining_type_bytes)?;
    let usize_constants = parse_external_declarations(
        &external_constants, &constant_sources, target, ExternalUsizeConstant::parse,
    )?;
    let imports = HostedTypeImports { unit_enums: &unit_enums, records: &records };
    let (object, symbol) = compile_hosted_source_function_with_imports::<
        MAX_OBJECT_BYTES,
        MAX_CODE_BYTES,
        MAX_ITEMS,
        MAX_PARAMETERS,
        MAX_CONSTANTS,
        MAX_EXPRESSION_NODES,
    >(&source, function, object_format, target, options, imports, &usize_constants)
    .map_err(|error| format_compile_error(input, &source, error))?;
    match emit {
        EmitKind::Object(_) => {
            mrml_runtime::write_file(output, object.bytes())?;
            println!(
                "compiled {} to {} deterministic object bytes",
                function,
                object.len()
            );
            if symbol != function.as_str() {
                println!("object export: {}", symbol);
            }
        }
        EmitKind::Pe => {
            write_linked_pe(
                &[object.bytes()],
                &[0],
                &[0],
                &[None],
                &[true],
                symbol,
                output,
            )?;
        }
        EmitKind::ElfExecutable => {
            write_linked_elf(&[object.bytes()], &[0], &[0], symbol, output)?;
        }
    }
    Ok(())
}

const SOURCE_INSPECTION_USAGE: &str =
    "expected --inspect-source or --inspect-source-json followed by INPUT --target-os linux|windows --features [NAME ...]\n\
     --inspect-source-json reports parse and file-read failures as JSON on standard output";

const SOURCE_INSPECTION_BATCH_USAGE: &str =
    "expected --inspect-sources-json --target-os linux|windows --features [NAME ...] -- INPUT [INPUT ...]";
const MAX_SOURCE_INSPECTION_BATCH_INPUTS: usize = 64;
const MAX_SOURCE_INSPECTION_BATCH_PATH_BYTES: usize = 4096;

enum SourceInspectionOutput {
    Text,
    Json,
}

struct SourceInspection<'a> {
    input: &'a str,
    target: TargetLayout,
    features: SourceFeatures<'a>,
}

fn parse_source_inspection<'a>(
    arguments: &'a [Text],
    names: &'a mut [&'a str; SourceFeatures::MAX_NAMES],
) -> Result<SourceInspection<'a>> {
    let [input, target_flag, os, feature_flag, enabled @ ..] = arguments else {
        return Err(anyhow!("{}", SOURCE_INSPECTION_USAGE));
    };
    if target_flag != "--target-os" || feature_flag != "--features" {
        return Err(anyhow!("{}", SOURCE_INSPECTION_USAGE));
    }
    if input.is_empty() {
        return Err(anyhow!("expected a nonempty source inspection input path"));
    }
    Ok(SourceInspection {
        input: input.as_str(),
        target: source_inspection_target(os)?,
        features: source_inspection_features(enabled, names)?,
    })
}

fn source_inspection_target(os: &str) -> Result<TargetLayout> {
    let os = match os {
        "linux" => HostedTargetOs::Linux,
        "windows" => HostedTargetOs::Windows,
        _ => return Err(anyhow!("source inspection target OS must be linux or windows")),
    };
    Ok(TargetLayout::hosted_x86_64(os))
}

fn source_inspection_features<'a>(
    enabled: &'a [Text],
    names: &'a mut [&'a str; SourceFeatures::MAX_NAMES],
) -> Result<SourceFeatures<'a>> {
    let max_names = names.len();
    let names = names.get_mut(..enabled.len()).ok_or_else(|| {
        anyhow!("source inspection allows at most {} feature names", max_names)
    })?;
    for (name, argument) in names.iter_mut().zip(enabled) {
        let argument = argument.as_str();
        if argument.is_empty() || argument.starts_with('-') {
            return Err(anyhow!("expected a feature name after --features"));
        }
        *name = argument;
    }
    SourceFeatures::new(names)
        .ok_or_else(|| anyhow!("source inspection allows at most {} feature names", max_names))
}

struct SourceInspectionBatch<'a> {
    inputs: &'a [Text],
    target: TargetLayout,
    features: SourceFeatures<'a>,
}

fn parse_source_inspection_batch<'a>(
    arguments: &'a [Text],
    names: &'a mut [&'a str; SourceFeatures::MAX_NAMES],
) -> Result<SourceInspectionBatch<'a>> {
    parse_source_inspection_inputs(arguments, names, SOURCE_INSPECTION_BATCH_USAGE)
}

fn parse_source_inspection_inputs<'a>(
    arguments: &'a [Text],
    names: &'a mut [&'a str; SourceFeatures::MAX_NAMES],
    usage: &str,
) -> Result<SourceInspectionBatch<'a>> {
    let [target_flag, os, feature_flag, rest @ ..] = arguments else {
        return Err(anyhow!("{}", usage));
    };
    if target_flag != "--target-os" || feature_flag != "--features" {
        return Err(anyhow!("{}", usage));
    }
    let separator = rest
        .iter()
        .position(|argument| argument == "--")
        .ok_or_else(|| anyhow!("{}", usage))?;
    let (enabled, separator_and_inputs) = rest.split_at(separator);
    let inputs = &separator_and_inputs[1..];
    if inputs.is_empty() || inputs.len() > MAX_SOURCE_INSPECTION_BATCH_INPUTS {
        return Err(anyhow!(
            "source inspection batch requires 1 to {} input paths after --",
            MAX_SOURCE_INSPECTION_BATCH_INPUTS,
        ));
    }
    if let Some(index) = inputs
        .iter()
        .position(|input| input.is_empty() || input.len() > MAX_SOURCE_INSPECTION_BATCH_PATH_BYTES)
    {
        return Err(anyhow!(
            "source inspection batch path {} must contain 1 to {} UTF-8 bytes",
            index + 1,
            MAX_SOURCE_INSPECTION_BATCH_PATH_BYTES,
        ));
    }
    Ok(SourceInspectionBatch {
        inputs,
        target: source_inspection_target(os)?,
        features: source_inspection_features(enabled, names)?,
    })
}

fn parse_inspected_source<const ITEMS: usize, const PARAMETERS: usize>(
    request: &SourceInspection<'_>,
    source: &str,
) -> Result<usize, CompileError> {
    mrml_rustc::inspect_source_module::<ITEMS, PARAMETERS>(source, request.target, request.features)
}

fn inspect_source_item_count<const ITEMS: usize, const PARAMETERS: usize>(
    request: SourceInspection<'_>,
    source: &str,
) -> Result<usize> {
    parse_inspected_source::<ITEMS, PARAMETERS>(&request, source)
        .map_err(|error| format_compile_error(request.input, source, error))
}

fn source_inspection_json(
    input: &str,
    source: &str,
    result: &Result<usize, CompileError>,
) -> mrml_json::Value {
    match result {
        Ok(count) => mrml_json::object([
            ("active_items", (*count).into()),
            ("path", input.into()),
            ("status", "ok".into()),
        ]),
        Err(error) => {
            let span = source_diagnostic_location(source, error).map(|location| {
                let (line, column) = location.position.unzip();
                mrml_json::object([
                    ("byte_end", location.span.end.into()),
                    ("byte_start", location.span.start.into()),
                    ("column", column.into()),
                    ("line", line.into()),
                ])
            });
            let unexpected = unexpected_character_message(source, error);
            let message = unexpected
                .as_ref()
                .map_or_else(|| error.message(), mrml_error::Error::as_str);
            source_inspection_error_json(input, message, span)
        }
    }
}

fn source_inspection_error_json(
    input: &str,
    message: &str,
    span: Option<mrml_json::Value>,
) -> mrml_json::Value {
    mrml_json::object([
        (
            "diagnostic",
            mrml_json::object([("message", message.into()), ("span", span.into())]),
        ),
        ("path", input.into()),
        ("status", "error".into()),
    ])
}

fn write_source_inspection_json(record: &mrml_json::Value) -> Result<()> {
    let json = mrml_json::stringify(record);
    mrml_runtime::write_stdout(format_args!("{json}\n"))
        .map_err(|_| anyhow!("could not write source inspection JSON"))
}

fn source_inspection_read_message(error: mrml_runtime::BoundedReadError) -> mrml_error::Error {
    match error {
        mrml_runtime::BoundedReadError::File(error) => error.into(),
        mrml_runtime::BoundedReadError::LimitExceeded => {
            anyhow!("source file exceeds the {}-byte limit", MAX_SOURCE_BYTES)
        }
    }
}

fn source_inspection_read_error(input: &str, message: &str) -> mrml_error::Error {
    anyhow!("could not read source {:?}: {}", input, message)
}

struct SourceInspectionDeclaration {
    name: Text,
    name_span: mrml_rustc::Span,
    span: mrml_rustc::Span,
}

struct SourceInspectionRecord {
    inspection: mrml_json::Value,
    declaration: Option<SourceInspectionDeclaration>,
    leading_declarations: Option<mrml_json::Value>,
}

fn inspect_source_json_file(request: &SourceInspection<'_>) -> (mrml_json::Value, Result<()>) {
    let (record, outcome) = inspect_source_json_file_with(request, false, false);
    (record.inspection, outcome)
}

fn inspect_source_json_file_with(
    request: &SourceInspection<'_>,
    observe_declaration: bool,
    observe_leading_declarations: bool,
) -> (SourceInspectionRecord, Result<()>) {
    let source = match mrml_runtime::read_file_text_with_limit(request.input, MAX_SOURCE_BYTES) {
        Ok(source) => source,
        Err(error) => {
            let message = source_inspection_read_message(error);
            let record = source_inspection_error_json(request.input, message.as_str(), None);
            return (
                SourceInspectionRecord {
                    inspection: record,
                    declaration: None,
                    leading_declarations: observe_leading_declarations.then_some(mrml_json::Value::Null),
                },
                Err(source_inspection_read_error(request.input, message.as_str())),
            );
        }
    };
    inspect_source_json_text::<MAX_ITEMS, MAX_PARAMETERS>(
        request,
        &source,
        observe_declaration,
        observe_leading_declarations,
    )
}

fn inspect_source_json_text<const ITEMS: usize, const PARAMETERS: usize>(
    request: &SourceInspection<'_>,
    source: &str,
    observe_declaration: bool,
    observe_leading_declarations: bool,
) -> (SourceInspectionRecord, Result<()>) {
    let (result, declaration) = if observe_declaration {
        mrml_rustc::pipeline::inspect_source_module_with_declaration::<ITEMS, PARAMETERS>(
            source, request.target, request.features,
        )
    } else {
        (parse_inspected_source::<ITEMS, PARAMETERS>(request, source), None)
    };
    let inspection = source_inspection_json(request.input, source, &result);
    let outcome = result.map(|_| ()).map_err(|_| anyhow!("source inspection failed"));
    let declaration = declaration.map(|declaration| SourceInspectionDeclaration {
        name: declaration.name.into(),
        name_span: declaration.name_span,
        span: declaration.span,
    });
    let leading_declarations = observe_leading_declarations.then(|| {
        let prefix = mrml_rustc::pipeline::inspect_leading_module_declarations(source);
        mrml_json::Value::Array(
            prefix
                .into_iter()
                .flatten()
                .map(|head| source_inspection_declaration_json(head.name, head.name_span, head.span))
                .collect(),
        )
    });
    (SourceInspectionRecord { inspection, declaration, leading_declarations }, outcome)
}

fn source_inspection_declaration_json(
    name: &str,
    name_span: mrml_rustc::Span,
    span: mrml_rustc::Span,
) -> mrml_json::Value {
    let span_json = |span: mrml_rustc::Span| {
        mrml_json::object([
            ("byte_end", span.end.into()),
            ("byte_start", span.start.into()),
        ])
    };
    mrml_json::object([
        ("name", name.into()),
        ("name_span", span_json(name_span)),
        ("span", span_json(span)),
    ])
}

#[cfg_attr(test, allow(dead_code))]
fn inspect_source(arguments: &[Text], output: SourceInspectionOutput) -> Result<()> {
    let mut names = [""; SourceFeatures::MAX_NAMES];
    let request = parse_source_inspection(arguments, &mut names)?;
    match output {
        SourceInspectionOutput::Text => {
            let source = mrml_runtime::read_file_text_with_limit(request.input, MAX_SOURCE_BYTES)
                .map_err(|error| {
                    let message = source_inspection_read_message(error);
                    source_inspection_read_error(request.input, message.as_str())
                })?;
            let count = inspect_source_item_count::<MAX_ITEMS, MAX_PARAMETERS>(request, &source)?;
            println!("parsed {} active source items", count);
            Ok(())
        }
        SourceInspectionOutput::Json => {
            let (record, outcome) = inspect_source_json_file(&request);
            write_source_inspection_json(&record)?;
            outcome
        }
    }
}

fn inspect_sources_json(
    arguments: &[Text],
    inspect_file: impl FnMut(&SourceInspection<'_>) -> (mrml_json::Value, Result<()>),
    mut write_record: impl FnMut(&mrml_json::Value) -> Result<()>,
) -> Result<()> {
    let mut names = [""; SourceFeatures::MAX_NAMES];
    let request = parse_source_inspection_batch(arguments, &mut names)?;
    inspect_source_batch(request, inspect_file, |_, record| write_record(&record))
}

fn inspect_source_batch<T>(
    request: SourceInspectionBatch<'_>,
    mut inspect_file: impl FnMut(&SourceInspection<'_>) -> (T, Result<()>),
    mut write_record: impl FnMut(usize, T) -> Result<()>,
) -> Result<()> {
    let mut failed = false;
    for (unit, input) in request.inputs.iter().enumerate() {
        let (record, outcome) = inspect_file(&SourceInspection {
            input: input.as_str(),
            target: request.target,
            features: request.features,
        });
        write_record(unit, record)?;
        failed |= outcome.is_err();
    }
    if failed {
        Err(anyhow!("source inspection failed for one or more files"))
    } else {
        Ok(())
    }
}

const SOURCE_INSPECTION_SET_USAGE: &str =
    "expected --inspect-source-set-json [--edge PARENT:NAME=CHILD ...] --target-os linux|windows --features [NAME ...] -- INPUT [INPUT ...]";

struct SourceInspectionEdge<'a> {
    parent: usize,
    name: &'a str,
    child: usize,
}

fn parse_source_inspection_edge(argument: &str) -> Option<SourceInspectionEdge<'_>> {
    if argument.len() > MAX_SOURCE_INSPECTION_BATCH_PATH_BYTES {
        return None;
    }
    let (parent, association) = argument.split_once(':')?;
    let (name, child) = association.split_once('=')?;
    if name.is_empty() || name.contains(':') {
        return None;
    }
    Some(SourceInspectionEdge {
        parent: parent.parse().ok()?,
        name,
        child: child.parse().ok()?,
    })
}

const SOURCE_SET_CHECK_USAGE: &str =
    "expected --check-source-set [--caller MODULE::FUNCTION] --edge PARENT:NAME=CHILD --edge PARENT:NAME=CHILD [--edge PARENT:NAME=CHILD] --target-os linux|windows --features [NAME ...] -- ROOT CHILD CHILD [CHILD]";

fn check_hosted_source_set(
    arguments: &[Text],
    read_source: impl FnMut(&str, usize) -> Result<Text>,
) -> Result<(usize, usize)> {
    let (caller, arguments) = match arguments {
        [flag, selector, rest @ ..] if flag == "--caller" => (Some(selector.as_str()), rest),
        _ => (None, arguments),
    };
    let [first_flag, first, second_flag, second, remaining @ ..] = arguments else {
        return Err(anyhow!("{}", SOURCE_SET_CHECK_USAGE));
    };
    if first_flag != "--edge" || second_flag != "--edge" {
        return Err(anyhow!("{}", SOURCE_SET_CHECK_USAGE));
    }
    let first = parse_source_check_association(first.as_str())?;
    let second = parse_source_check_association(second.as_str())?;
    let (third, remaining) = match remaining {
        [flag, edge, rest @ ..] if flag == "--edge" && caller.is_some() => {
            (Some(parse_source_check_association(edge.as_str())?), rest)
        }
        _ => (None, remaining),
    };
    let mut names = [""; SourceFeatures::MAX_NAMES];
    let request = parse_source_inspection_inputs(remaining, &mut names, SOURCE_SET_CHECK_USAGE)?;
    let map_check_error = |error| format_hosted_source_check_error(error, caller.is_some(), third.is_some());

    if let (Some(selector), Some(third)) = (caller, third) {
        let [root, first_child, second_child, third_child] = request.inputs else {
            return Err(anyhow!("source check requires exactly four input paths for three edges"));
        };
        let check = HostedThreeSiblingCheck::new(
            [first, second, third], request.target, request.features, selector,
        ).map_err(map_check_error)?;
        let sources = read_hosted_source_units([root, first_child, second_child, third_child], read_source)?;
        return check.check(sources.each_ref().map(Text::as_str)).map_err(map_check_error);
    }

    let [root, first_child, second_child] = request.inputs else {
        return Err(anyhow!("source check requires exactly three input paths after --"));
    };
    let check = match caller {
        Some(selector) => HostedPackageCheck::for_caller(
            [first, second], request.target, request.features, selector,
        ),
        None => HostedPackageCheck::new([first, second], request.target, request.features),
    }.map_err(map_check_error)?;
    let sources = read_hosted_source_units([root, first_child, second_child], read_source)?;
    check.check(sources.each_ref().map(Text::as_str)).map_err(map_check_error)
}

const SOURCE_SET_CONSUMER_USAGE: &str =
    "expected --check-source-set --consumer MODULE --edge PARENT:NAME=CHILD --edge PARENT:NAME=CHILD --edge PARENT:NAME=CHILD --target-os linux|windows --features [NAME ...] -- ROOT CHILD CHILD CHILD";

fn check_hosted_consumer_source_set(
    arguments: &[Text],
    read_source: impl FnMut(&str, usize) -> Result<Text>,
) -> Result<Text> {
    use core::fmt::Write;

    let [flag, consumer, first_flag, first, second_flag, second, third_flag, third, remaining @ ..] = arguments else {
        return Err(anyhow!("{}", SOURCE_SET_CONSUMER_USAGE));
    };
    if flag != "--consumer" || first_flag != "--edge" || second_flag != "--edge" || third_flag != "--edge" {
        return Err(anyhow!("{}", SOURCE_SET_CONSUMER_USAGE));
    }
    let associations = [
        parse_source_check_association(first.as_str())?,
        parse_source_check_association(second.as_str())?,
        parse_source_check_association(third.as_str())?,
    ];
    let mut names = [""; SourceFeatures::MAX_NAMES];
    let request = parse_source_inspection_inputs(remaining, &mut names, SOURCE_SET_CONSUMER_USAGE)?;
    let [root, first_child, second_child, third_child] = request.inputs else {
        return Err(anyhow!("source import check requires exactly four input paths for three edges"));
    };
    let check = HostedImportGroupCheck::new(
        associations, request.target, request.features, consumer.as_str(),
    ).map_err(format_hosted_import_check_error)?;
    let sources = read_hosted_source_units([root, first_child, second_child, third_child], read_source)?;
    let resolved = check.check(sources.each_ref().map(Text::as_str))
        .map_err(format_hosted_import_check_error)?;
    let consumer_source = sources.get(resolved.consumer_unit()).ok_or_else(|| {
        anyhow!("source import check returned an invalid consumer unit")
    })?;

    let mut output = Text::new();
    for member in resolved.members() {
        let span = member.import_span();
        let name = consumer_source.as_str().get(span.start..span.end)
            .ok_or_else(|| anyhow!("source import check returned an invalid import span"))?;
        let namespace = match member.namespace() {
            DeclarationNamespace::Type => "type",
            DeclarationNamespace::Value => "value",
        };
        writeln!(
            &mut output, "checked import {name} {namespace} unit {} item {}",
            member.provider_unit(), member.provider_item(),
        ).map_err(|_| anyhow!("could not format source import check result"))?;
    }
    Ok(output)
}

fn format_hosted_import_check_error(error: RootImportGroupError) -> mrml_error::Error {
    match error {
        RootImportGroupError::UnsupportedTarget => anyhow!("source import check requires a hosted x86-64 target"),
        RootImportGroupError::SourceByteLimit => anyhow!("source check total byte limit exceeded"),
        RootImportGroupError::InvalidConsumer => anyhow!("source import check consumer must name a supplied child"),
        RootImportGroupError::Root(RootTypeExportError::InvalidEdges) =>
            anyhow!("source import check requires one root edge per declared module to distinct children"),
        RootImportGroupError::Root(error) => anyhow!("source import check refused the root exports: {:?}", error),
        RootImportGroupError::ConsumerParse(error) =>
            anyhow!("source import check refused the consumer at {}..{}: {:?}", error.span.start, error.span.end, error.kind),
        RootImportGroupError::MissingGroup => anyhow!("source import check requires a leading use crate::{{...}} group"),
        RootImportGroupError::MissingMember(span) =>
            anyhow!("source import member missing at {}..{}", span.start, span.end),
        RootImportGroupError::AmbiguousMember(span) =>
            anyhow!("source import member ambiguous at {}..{}", span.start, span.end),
        RootImportGroupError::ShadowedMember(span) =>
            anyhow!("source import member shadowed at {}..{}", span.start, span.end),
    }
}

fn read_hosted_source_units<const COUNT: usize>(
    paths: [&Text; COUNT],
    mut read_source: impl FnMut(&str, usize) -> Result<Text>,
) -> Result<[Text; COUNT]> {
    let mut remaining = HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES;
    let mut sources = core::array::from_fn(|_| Text::new());
    for (path, source) in paths.into_iter().zip(sources.iter_mut()) {
        *source = read_source(path.as_str(), remaining)
            .map_err(|error| anyhow!("could not read source check input {}: {}", path, error))?;
        remaining = remaining.checked_sub(source.len())
            .ok_or_else(|| anyhow!("source check total byte limit exceeded"))?;
    }
    Ok(sources)
}

fn parse_source_check_association(argument: &str) -> Result<SourceAssociation<'_>> {
    parse_source_inspection_edge(argument)
        .map(|edge| SourceAssociation {
            declaring: edge.parent,
            name: edge.name,
            child: edge.child,
        })
        .ok_or_else(|| anyhow!("expected --edge PARENT:NAME=CHILD"))
}

fn format_hosted_source_check_error(
    error: HostedPackageCheckError,
    explicit: bool,
    three_children: bool,
) -> mrml_error::Error {
    match error {
        HostedPackageCheckError::UnsupportedTarget => anyhow!("source check requires a hosted x86-64 target"),
        HostedPackageCheckError::InvalidCaller =>
            anyhow!("source check caller must be MODULE::FUNCTION for a supplied child"),
        HostedPackageCheckError::InvalidEdges if explicit =>
            anyhow!("source check requires one root edge per declared module to distinct children"),
        HostedPackageCheckError::InvalidEdges =>
            anyhow!("source check requires unique root edges to distinct component_resolution and system_generation units"),
        HostedPackageCheckError::SourceByteLimit => anyhow!("source check total byte limit exceeded"),
        HostedPackageCheckError::UnsupportedRoot if three_children =>
            anyhow!("source check root must contain only three distinct private out-of-line module declarations"),
        HostedPackageCheckError::UnsupportedRoot if explicit =>
            anyhow!("source check root must contain only two distinct private out-of-line module declarations"),
        HostedPackageCheckError::UnsupportedRoot =>
            anyhow!("source check root must contain only private component_resolution and system_generation declarations, in that order"),
        HostedPackageCheckError::Call(kind) => anyhow!("source check refused the selected call: {:?}", kind),
    }
}

fn inspect_source_set_json(
    mut arguments: &[Text],
    mut inspect_file: impl FnMut(&SourceInspection<'_>, bool) -> (SourceInspectionRecord, Result<()>),
    mut write_record: impl FnMut(&mrml_json::Value) -> Result<()>,
) -> Result<()> {
    let observe_leading_declarations =
        arguments.first().is_some_and(|flag| flag == "--leading-declarations");
    if observe_leading_declarations {
        arguments = &arguments[1..];
    }
    let mut edges = Vector::<SourceInspectionEdge<'_>>::new();
    while arguments.first().is_some_and(|flag| flag == "--edge") {
        let [_, argument, remaining @ ..] = arguments else {
            return Err(anyhow!("{}", SOURCE_INSPECTION_SET_USAGE));
        };
        if edges.len() == MAX_SOURCE_INSPECTION_BATCH_INPUTS {
            return Err(anyhow!(
                "source inspection set accepts at most {} edges",
                MAX_SOURCE_INSPECTION_BATCH_INPUTS,
            ));
        }
        let edge = parse_source_inspection_edge(argument.as_str())
            .ok_or_else(|| anyhow!("expected --edge PARENT:NAME=CHILD"))?;
        edges
            .try_push(edge)
            .map_err(|_| anyhow!("could not allocate source inspection edge"))?;
        arguments = remaining;
    }

    let mut names = [""; SourceFeatures::MAX_NAMES];
    let request =
        parse_source_inspection_inputs(arguments, &mut names, SOURCE_INSPECTION_SET_USAGE)?;
    for (index, edge) in edges.iter().enumerate() {
        if edge.parent >= request.inputs.len() {
            return Err(anyhow!("source inspection edge parent {} is not supplied", edge.parent));
        }
        if edge.child >= request.inputs.len() {
            return Err(anyhow!("source inspection edge child {} is not supplied", edge.child));
        }
        if edge.parent == edge.child {
            return Err(anyhow!("source inspection edge cannot point to its own parent"));
        }
        if edges[..index]
            .iter()
            .any(|prior| prior.parent == edge.parent && prior.name == edge.name)
        {
            return Err(anyhow!("duplicate source inspection edge {}:{}", edge.parent, edge.name));
        }
    }

    let inspect_file = |request: &SourceInspection<'_>| {
        inspect_file(request, observe_leading_declarations)
    };
    inspect_source_batch(request, inspect_file, |unit, record| {
        let SourceInspectionRecord { inspection, declaration, leading_declarations } = record;
        let mut supplied_children = Vector::new();
        for edge in edges.iter().filter(|edge| edge.parent == unit) {
            let declaration_verified = declaration
                .as_ref()
                .is_some_and(|declaration| declaration.name.as_str() == edge.name);
            supplied_children
                .try_push(mrml_json::object([
                    ("declaration_verified", declaration_verified.into()),
                    ("name", edge.name.into()),
                    ("unit", edge.child.into()),
                ]))
                .map_err(|_| anyhow!("could not allocate source inspection record"))?;
        }
        let declaration = declaration.map(|head| {
            source_inspection_declaration_json(head.name.as_str(), head.name_span, head.span)
        });
        let mut output = mrml_json::object([
            ("declaration", declaration.into()),
            ("inspection", inspection),
            ("supplied_children", mrml_json::Value::Array(supplied_children)),
            ("unit", unit.into()),
        ]);
        if let (Some(prefix), mrml_json::Value::Object(fields)) = (leading_declarations, &mut output) {
            fields.try_insert("leading_declarations".into(), prefix)
                .map_err(|_| anyhow!("could not allocate source inspection record"))?;
        }
        write_record(&output)
    })
}

#[cfg_attr(test, allow(dead_code))]
#[inline(never)]
fn read_external_type_sources(
    inputs: &[(&str, &str)],
    remaining_bytes: &mut usize,
) -> Result<Vector<Text>> {
    let mut sources = Vector::with_capacity(inputs.len())
        .map_err(|_| anyhow!("could not allocate external type sources"))?;
    for &(_, path) in inputs {
        let limit = MAX_SOURCE_BYTES.min(*remaining_bytes);
        let source = mrml_runtime::read_file_text_bounded(path, limit)
            .map_err(|error| anyhow!("could not read external type source {} within {} bytes: {}", path, limit, error))?;
        *remaining_bytes = remaining_bytes.checked_sub(source.len())
            .ok_or_else(|| anyhow!("external type source budget exceeded"))?;
        sources.try_push(source)
            .map_err(|_| anyhow!("could not store external type source"))?;
    }
    Ok(sources)
}

// The compiler borrows the heap-backed descriptors after this parse frame returns.
#[cfg_attr(test, allow(dead_code))]
#[inline(never)]
fn parse_external_declarations<'source, Declaration>(
    inputs: &[(&'source str, &'source str)],
    sources: &'source [Text],
    target: TargetLayout,
    parse: fn(&'source str, &'source str, TargetLayout) -> core::result::Result<Declaration, mrml_rustc::ParseError>,
) -> Result<Vector<Declaration>> {
    let mut declarations = Vector::with_capacity(inputs.len())
        .map_err(|_| anyhow!("could not allocate external type declarations"))?;
    for (&(crate_name, path), declaration) in inputs.iter().zip(sources) {
        let descriptor = parse(crate_name, declaration, target).map_err(|error| {
            format_compile_error(path, declaration, CompileError {
                kind: CompileErrorKind::Parse(error.kind),
                span: Some(error.span),
            })
        })?;
        declarations.try_push(descriptor)
            .map_err(|_| anyhow!("could not store external type declaration"))?;
    }
    Ok(declarations)
}

struct SourceDiagnosticLocation {
    span: mrml_rustc::Span,
    position: Option<(usize, usize)>,
}

fn source_diagnostic_location(source: &str, error: &CompileError) -> Option<SourceDiagnosticLocation> {
    let span = error.span?;
    let position = source.get(..span.start).map(|prefix| {
        let line = prefix.bytes().filter(|&byte| byte == b'\n').count() + 1;
        let line_start = prefix.rsplit_once('\n').map_or(prefix, |(_, line)| line);
        (line, line_start.chars().count() + 1)
    });
    Some(SourceDiagnosticLocation { span, position })
}

fn unexpected_character_message(source: &str, error: &CompileError) -> Option<mrml_error::Error> {
    let CompileErrorKind::Parse(mrml_rustc::ParseErrorKind::Lexical(mrml_rustc::LexError {
        kind: mrml_rustc::LexErrorKind::UnexpectedByte,
        span,
    })) = error.kind
    else {
        return None;
    };
    let mut characters = source.get(span.start..span.end)?.chars();
    let (Some(character), None) = (characters.next(), characters.next()) else {
        return None;
    };
    let escaped = character.escape_unicode();
    Some(mrml_error::formatted(format_args!(
        "unexpected character `{escaped}`"
    )))
}

fn format_compile_error(input: &str, source: &str, error: CompileError) -> mrml_error::Error {
    if matches!(
        error.kind,
        CompileErrorKind::Parse(_)
            | CompileErrorKind::Semantic(_)
            | CompileErrorKind::TraitDeclaration(_)
            | CompileErrorKind::TraitImplementation(_)
            | CompileErrorKind::TraitObligation(_)
    ) && let Some(SourceDiagnosticLocation {
        span,
        position: Some((line, column)),
    }) = source_diagnostic_location(source, &error)
    {
        if let Some(message) = unexpected_character_message(source, &error) {
            return mrml_error::formatted(format_args!(
                "{input}:{line}:{column}: {message} at bytes {}..{}",
                span.start, span.end,
            ));
        }
        return mrml_error::formatted(format_args!("{input}:{line}:{column}: {error}"));
    }
    mrml_error::message(error)
}

fn read_link_objects(
    paths: &[Text],
    format: ObjectFormat,
    entry: &str,
) -> Result<Vector<LinkFile>> {
    if paths.is_empty() || paths.len() > MAX_LINK_INPUTS {
        return Err(anyhow!("link input count must be between 1 and 256"));
    }
    let mut objects = Vector::with_capacity(paths.len())
        .map_err(|_| anyhow!("could not allocate link input list"))?;
    let mut referenced = Vector::with_capacity(MAX_ARCHIVE_SYMBOLS)
        .map_err(|_| anyhow!("could not allocate unresolved-symbol list"))?;
    let mut defined = Vector::with_capacity(MAX_ARCHIVE_SYMBOLS)
        .map_err(|_| anyhow!("could not allocate defined-symbol list"))?;
    referenced
        .try_push(Text::from(entry))
        .map_err(|_| anyhow!("could not allocate unresolved-symbol list"))?;
    let mut thin_index_selection_safe = true;
    for path in paths {
        let file = MappedFile::open_bounded(path, MAX_ARCHIVE_BYTES)?;
        if file.as_ref().get(..8) == Some(b"!<thin>\n") {
            let archive = decode_unix_archive(file.as_ref()).map_err(mrml_error::message)?;
            let parent = canonical_path(
                parent_path(path)
                    .ok_or_else(|| anyhow!("thin archive path has no parent directory"))?,
            )?;
            let mut materialized = Vector::with_capacity(MAX_ARCHIVE_BYTES)
                .map_err(|_| anyhow!("could not allocate thin archive materialization"))?;
            materialized
                .try_extend_from_slice(b"!<arch>\n")
                .map_err(|_| anyhow!("thin archive materialization exceeds 64 MiB"))?;
            let mut selected = [false; MAX_ARCHIVE_MEMBERS];
            let mut selected_files = Vector::with_capacity(MAX_LINK_INPUTS)
                .map_err(|_| anyhow!("could not allocate selected thin-member list"))?;
            if !archive.has_symbol_index() || !thin_index_selection_safe {
                selected[..archive.members().len()].fill(true);
                thin_index_selection_safe = false;
            } else {
                let mut reference_cursor = 0usize;
                while reference_cursor < referenced.len() {
                    let symbol = &referenced[reference_cursor];
                    reference_cursor += 1;
                    if defined.iter().any(|definition| definition == symbol) {
                        continue;
                    }
                    let Some(candidate) = archive.symbols().iter().find(|candidate| {
                        candidate.symbol == symbol.as_str() && !selected[candidate.member_index]
                    }) else {
                        continue;
                    };
                    selected[candidate.member_index] = true;
                    let member = &archive.members()[candidate.member_index];
                    let member_file = open_thin_archive_member(&parent, member.name)?;
                    scan_link_object_symbols_owned(
                        member_file.as_ref(),
                        format,
                        &mut referenced,
                        &mut defined,
                    )?;
                    if !defined
                        .iter()
                        .any(|definition| definition.as_str() == candidate.symbol)
                    {
                        return Err(anyhow!(
                            "thin archive symbol index does not match its object member"
                        ));
                    }
                    selected_files
                        .try_push(SelectedThinMember {
                            member_index: candidate.member_index,
                            file: member_file,
                        })
                        .map_err(|_| anyhow!("selected thin-member count exceeds 256"))?;
                }
            }
            for (member_index, member) in archive.members().iter().enumerate() {
                if !member.external {
                    return Err(anyhow!("thin archive contains an embedded object member"));
                }
                if !selected[member_index] {
                    append_materialized_archive_member(&mut materialized, "lib.rmeta", &[])?;
                    continue;
                }
                let selected_file = selected_files
                    .iter()
                    .find(|selected| selected.member_index == member_index);
                let eager_file;
                let member_bytes = if let Some(selected_file) = selected_file {
                    selected_file.file.as_ref()
                } else {
                    eager_file = open_thin_archive_member(&parent, member.name)?;
                    eager_file.as_ref()
                };
                append_materialized_archive_member(&mut materialized, member.name, member_bytes)?;
            }
            objects
                .try_push(LinkFile::Buffered(materialized))
                .map_err(|_| anyhow!("could not allocate link input list"))?;
        } else {
            if file.as_ref().get(..8) == Some(b"!<arch>\n") {
                thin_index_selection_safe = false;
            } else if thin_index_selection_safe {
                scan_link_object_symbols_owned(
                    file.as_ref(),
                    format,
                    &mut referenced,
                    &mut defined,
                )?;
            }
            objects
                .try_push(LinkFile::Mapped(file))
                .map_err(|_| anyhow!("could not allocate link input list"))?;
        }
    }
    Ok(objects)
}

fn open_thin_archive_member(parent: &Text, name: &str) -> Result<MappedFile> {
    let member_path = canonical_path(&join_path(parent, name))?;
    let relative = member_path
        .strip_prefix(parent.as_str())
        .filter(|relative| relative.starts_with('/') || relative.starts_with('\\'))
        .ok_or_else(|| anyhow!("thin archive member escapes its archive directory"))?;
    if relative.len() == 1 {
        return Err(anyhow!(
            "thin archive member resolves to its archive directory"
        ));
    }
    Ok(MappedFile::open_bounded(&member_path, MAX_ARCHIVE_BYTES)?)
}

fn append_materialized_archive_member(
    archive: &mut Vector<u8>,
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    let stored_size = name
        .len()
        .checked_add(bytes.len())
        .ok_or_else(|| anyhow!("thin archive member size overflow"))?;
    let record_size = 60usize
        .checked_add(stored_size)
        .and_then(|size| size.checked_add(stored_size & 1))
        .ok_or_else(|| anyhow!("thin archive materialization size overflow"))?;
    if checked_materialized_archive_size(archive.len(), record_size).is_none() {
        return Err(anyhow!("thin archive materialization exceeds 64 MiB"));
    }
    let mut header = [b' '; 60];
    header[..3].copy_from_slice(b"#1/");
    write_archive_decimal(&mut header[3..16], name.len())?;
    write_archive_decimal(&mut header[48..58], stored_size)?;
    header[58..60].copy_from_slice(b"`\n");
    archive
        .try_extend_from_slice(&header)
        .and_then(|_| archive.try_extend_from_slice(name.as_bytes()))
        .and_then(|_| archive.try_extend_from_slice(bytes))
        .map_err(|_| anyhow!("thin archive materialization exceeds 64 MiB"))?;
    if stored_size & 1 != 0 {
        archive
            .try_push(b'\n')
            .map_err(|_| anyhow!("thin archive materialization exceeds 64 MiB"))?;
    }
    Ok(())
}

fn checked_materialized_archive_size(current: usize, record: usize) -> Option<usize> {
    current
        .checked_add(record)
        .filter(|size| *size <= MAX_ARCHIVE_BYTES)
}

fn write_archive_decimal(field: &mut [u8], mut value: usize) -> Result<()> {
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + u8::try_from(value % 10).map_err(|_| anyhow!("decimal overflow"))?;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let encoded = &digits[start..];
    if encoded.len() > field.len() {
        return Err(anyhow!("archive decimal field overflow"));
    }
    field[..encoded.len()].copy_from_slice(encoded);
    Ok(())
}

fn link_object_refs<'a, T: AsRef<[u8]>>(
    objects: &'a [T],
    format: ObjectFormat,
    entry: &'a str,
) -> Result<LinkObjectRefs<'a>> {
    let mut refs: Vector<&'a [u8]> = Vector::with_capacity(MAX_LINK_INPUTS)
        .map_err(|_| anyhow!("could not allocate link input reference list"))?;
    let mut archive_group = Vector::with_capacity(MAX_LINK_INPUTS)
        .map_err(|_| anyhow!("could not allocate link input origin list"))?;
    let mut archive_member = Vector::with_capacity(MAX_LINK_INPUTS)
        .map_err(|_| anyhow!("could not allocate link member origin list"))?;
    let mut import_alias = Vector::with_capacity(MAX_LINK_INPUTS)
        .map_err(|_| anyhow!("could not allocate link import-alias list"))?;
    let mut archive_indexed = Vector::with_capacity(MAX_LINK_INPUTS)
        .map_err(|_| anyhow!("could not allocate link index-presence list"))?;
    if !objects
        .iter()
        .any(|object| object.as_ref().get(..8) == Some(b"!<arch>\n"))
    {
        for object in objects {
            refs.try_push(object.as_ref())
                .map_err(|_| anyhow!("could not allocate link input reference list"))?;
            archive_group
                .try_push(0)
                .map_err(|_| anyhow!("could not allocate link input origin list"))?;
            archive_member
                .try_push(0)
                .map_err(|_| anyhow!("could not allocate link member origin list"))?;
            import_alias
                .try_push(None)
                .map_err(|_| anyhow!("could not allocate link import-alias list"))?;
            archive_indexed
                .try_push(true)
                .map_err(|_| anyhow!("could not allocate link index-presence list"))?;
        }
        if refs.is_empty() {
            return Err(anyhow!("link input list contains no object members"));
        }
        return Ok(LinkObjectRefs {
            bytes: refs,
            archive_group,
            archive_member,
            import_alias,
            archive_indexed,
        });
    }
    let mut referenced = Vector::with_capacity(MAX_ARCHIVE_SYMBOLS)
        .map_err(|_| anyhow!("could not allocate unresolved-symbol list"))?;
    let mut defined = Vector::with_capacity(MAX_ARCHIVE_SYMBOLS)
        .map_err(|_| anyhow!("could not allocate defined-symbol list"))?;
    referenced
        .try_push(entry)
        .map_err(|_| anyhow!("could not allocate unresolved-symbol list"))?;
    for object in objects {
        let object = object.as_ref();
        if object.get(..8) != Some(b"!<arch>\n") {
            scan_link_object_symbols(object, format, &mut referenced, &mut defined)?;
        }
    }
    let mut next_archive_group = 1u16;
    let mut indexed_selection_safe = true;
    for object in objects {
        let object = object.as_ref();
        if object.get(..8) == Some(b"!<arch>\n") {
            let archive = decode_unix_archive(object).map_err(mrml_error::message)?;
            let mut selected = [false; MAX_ARCHIVE_MEMBERS];
            if !archive.has_symbol_index() || !indexed_selection_safe {
                selected[..archive.members().len()].fill(true);
                indexed_selection_safe = false;
            } else {
                let mut reference_cursor = 0usize;
                while reference_cursor < referenced.len() {
                    let symbol = referenced[reference_cursor];
                    reference_cursor += 1;
                    if defined.iter().any(|defined| *defined == symbol) {
                        continue;
                    }
                    let Some(candidate) = archive.symbols().iter().find(|candidate| {
                        candidate.symbol == symbol && !selected[candidate.member_index]
                    }) else {
                        continue;
                    };
                    selected[candidate.member_index] = true;
                    scan_link_object_symbols(
                        archive.members()[candidate.member_index].bytes,
                        format,
                        &mut referenced,
                        &mut defined,
                    )
                    .map_err(|error| {
                        anyhow!(
                            "archive group {} member {} ({}) symbol inventory: {}",
                            next_archive_group,
                            candidate.member_index + 1,
                            archive.members()[candidate.member_index].name,
                            error
                        )
                    })?;
                    let import_alias = short_import_alias(
                        format,
                        archive.members()[candidate.member_index].bytes,
                        archive.symbols(),
                        candidate.member_index,
                    )?;
                    if let Some(alias) = import_alias
                        && !defined.iter().any(|defined| *defined == alias)
                    {
                        defined
                            .try_push(alias)
                            .map_err(|_| anyhow!("defined-symbol capacity exceeded"))?;
                    }
                    if !defined.iter().any(|defined| *defined == candidate.symbol) {
                        return Err(anyhow!(
                            "archive group {} member {} ({}) symbol index for {} does not match its object member",
                            next_archive_group,
                            candidate.member_index + 1,
                            archive.members()[candidate.member_index].name,
                            candidate.symbol,
                        ));
                    }
                }
            }
            for (member_index, member) in archive.members().iter().enumerate() {
                if member.name == "lib.rmeta" || member.name == "lib.rmeta-link" {
                    continue;
                }
                if !selected[member_index] {
                    continue;
                }
                if refs.len() == MAX_LINK_INPUTS {
                    return Err(anyhow!("expanded link input count exceeds 256"));
                }
                refs.try_push(member.bytes)
                    .map_err(|_| anyhow!("could not allocate link input reference list"))?;
                archive_group
                    .try_push(next_archive_group)
                    .map_err(|_| anyhow!("could not allocate link input origin list"))?;
                archive_member
                    .try_push(
                        u16::try_from(member_index + 1)
                            .map_err(|_| anyhow!("archive member identity overflow"))?,
                    )
                    .map_err(|_| anyhow!("could not allocate link member origin list"))?;
                import_alias
                    .try_push(short_import_alias(
                        format,
                        member.bytes,
                        archive.symbols(),
                        member_index,
                    )?)
                    .map_err(|_| anyhow!("could not allocate link import-alias list"))?;
                archive_indexed
                    .try_push(archive.has_symbol_index())
                    .map_err(|_| anyhow!("could not allocate link index-presence list"))?;
            }
            next_archive_group = next_archive_group
                .checked_add(1)
                .ok_or_else(|| anyhow!("archive group identity overflow"))?;
        } else {
            refs.try_push(&object[..])
                .map_err(|_| anyhow!("could not allocate link input reference list"))?;
            archive_group
                .try_push(0)
                .map_err(|_| anyhow!("could not allocate link input origin list"))?;
            archive_member
                .try_push(0)
                .map_err(|_| anyhow!("could not allocate link member origin list"))?;
            import_alias
                .try_push(None)
                .map_err(|_| anyhow!("could not allocate link import-alias list"))?;
            archive_indexed
                .try_push(true)
                .map_err(|_| anyhow!("could not allocate link index-presence list"))?;
        }
    }
    loop {
        let mut changed = false;
        let mut group = 1u16;
        for object in objects {
            let object = object.as_ref();
            if object.get(..8) != Some(b"!<arch>\n") {
                continue;
            }
            let archive = decode_unix_archive(object).map_err(mrml_error::message)?;
            if archive.has_symbol_index() {
                let mut reference_cursor = 0usize;
                while reference_cursor < referenced.len() {
                    let symbol = referenced[reference_cursor];
                    reference_cursor += 1;
                    if defined.iter().any(|defined| *defined == symbol) {
                        continue;
                    }
                    let Some(candidate) = archive.symbols().iter().find(|candidate| {
                        candidate.symbol == symbol
                            && !archive_group.iter().zip(archive_member.iter()).any(
                                |(selected_group, selected_member)| {
                                    *selected_group == group
                                        && usize::from(*selected_member)
                                            == candidate.member_index + 1
                                },
                            )
                    }) else {
                        continue;
                    };
                    let member = &archive.members()[candidate.member_index];
                    scan_link_object_symbols(member.bytes, format, &mut referenced, &mut defined)
                        .map_err(|error| {
                        anyhow!(
                            "archive group {} member {} ({}) symbol inventory: {}",
                            group,
                            candidate.member_index + 1,
                            member.name,
                            error
                        )
                    })?;
                    let alias = short_import_alias(
                        format,
                        member.bytes,
                        archive.symbols(),
                        candidate.member_index,
                    )?;
                    if let Some(alias) = alias
                        && !defined.iter().any(|defined| *defined == alias)
                    {
                        defined
                            .try_push(alias)
                            .map_err(|_| anyhow!("defined-symbol capacity exceeded"))?;
                    }
                    if !defined.iter().any(|defined| *defined == candidate.symbol) {
                        return Err(anyhow!(
                            "archive group {} member {} ({}) symbol index for {} does not match its object member",
                            group,
                            candidate.member_index + 1,
                            member.name,
                            candidate.symbol,
                        ));
                    }
                    if refs.len() == MAX_LINK_INPUTS {
                        return Err(anyhow!("expanded link input count exceeds 256"));
                    }
                    refs.try_push(member.bytes)
                        .map_err(|_| anyhow!("could not allocate link input reference list"))?;
                    archive_group
                        .try_push(group)
                        .map_err(|_| anyhow!("could not allocate link input origin list"))?;
                    archive_member
                        .try_push(
                            u16::try_from(candidate.member_index + 1)
                                .map_err(|_| anyhow!("archive member identity overflow"))?,
                        )
                        .map_err(|_| anyhow!("could not allocate link member origin list"))?;
                    import_alias
                        .try_push(alias)
                        .map_err(|_| anyhow!("could not allocate link import-alias list"))?;
                    archive_indexed
                        .try_push(true)
                        .map_err(|_| anyhow!("could not allocate link index-presence list"))?;
                    changed = true;
                }
            }
            group = group
                .checked_add(1)
                .ok_or_else(|| anyhow!("archive group identity overflow"))?;
        }
        if !changed {
            break;
        }
    }

    let selected_group = archive_group;
    let selected_member = archive_member;
    let mut ordered_refs = Vector::with_capacity(refs.len())
        .map_err(|_| anyhow!("could not allocate ordered link input reference list"))?;
    let mut ordered_group = Vector::with_capacity(refs.len())
        .map_err(|_| anyhow!("could not allocate ordered link input origin list"))?;
    let mut ordered_member = Vector::with_capacity(refs.len())
        .map_err(|_| anyhow!("could not allocate ordered link member origin list"))?;
    let mut ordered_alias = Vector::with_capacity(refs.len())
        .map_err(|_| anyhow!("could not allocate ordered link import-alias list"))?;
    let mut ordered_indexed = Vector::with_capacity(refs.len())
        .map_err(|_| anyhow!("could not allocate ordered link index-presence list"))?;
    let mut group = 1u16;
    for object in objects {
        let object = object.as_ref();
        if object.get(..8) == Some(b"!<arch>\n") {
            let archive = decode_unix_archive(object).map_err(mrml_error::message)?;
            for (member_index, member) in archive.members().iter().enumerate() {
                let member_number = u16::try_from(member_index + 1)
                    .map_err(|_| anyhow!("archive member identity overflow"))?;
                if member.name == "lib.rmeta"
                    || member.name == "lib.rmeta-link"
                    || !selected_group.iter().zip(selected_member.iter()).any(
                        |(selected_group, selected_member)| {
                            *selected_group == group && *selected_member == member_number
                        },
                    )
                {
                    continue;
                }
                ordered_refs
                    .try_push(member.bytes)
                    .map_err(|_| anyhow!("could not allocate ordered link input list"))?;
                ordered_group
                    .try_push(group)
                    .map_err(|_| anyhow!("could not allocate ordered link origin list"))?;
                ordered_member
                    .try_push(member_number)
                    .map_err(|_| anyhow!("could not allocate ordered link member list"))?;
                ordered_alias
                    .try_push(short_import_alias(
                        format,
                        member.bytes,
                        archive.symbols(),
                        member_index,
                    )?)
                    .map_err(|_| anyhow!("could not allocate ordered import-alias list"))?;
                ordered_indexed
                    .try_push(archive.has_symbol_index())
                    .map_err(|_| anyhow!("could not allocate ordered index-presence list"))?;
            }
            group = group
                .checked_add(1)
                .ok_or_else(|| anyhow!("archive group identity overflow"))?;
        } else {
            ordered_refs
                .try_push(object)
                .map_err(|_| anyhow!("could not allocate ordered link input list"))?;
            ordered_group
                .try_push(0)
                .map_err(|_| anyhow!("could not allocate ordered link origin list"))?;
            ordered_member
                .try_push(0)
                .map_err(|_| anyhow!("could not allocate ordered link member list"))?;
            ordered_alias
                .try_push(None)
                .map_err(|_| anyhow!("could not allocate ordered import-alias list"))?;
            ordered_indexed
                .try_push(true)
                .map_err(|_| anyhow!("could not allocate ordered index-presence list"))?;
        }
    }
    refs = ordered_refs;
    archive_group = ordered_group;
    archive_member = ordered_member;
    import_alias = ordered_alias;
    archive_indexed = ordered_indexed;
    if refs.is_empty() {
        return Err(anyhow!("link input list contains no object members"));
    }
    Ok(LinkObjectRefs {
        bytes: refs,
        archive_group,
        archive_member,
        import_alias,
        archive_indexed,
    })
}

fn short_import_alias<'a>(
    format: ObjectFormat,
    object: &[u8],
    symbols: &[mrml_rustc::ArchiveSymbol<'a>],
    member_index: usize,
) -> Result<Option<&'a str>> {
    if format != ObjectFormat::Coff {
        return Ok(None);
    }
    let Some(import) = x86_64_coff_short_import(object).map_err(mrml_error::message)? else {
        return Ok(None);
    };
    Ok(symbols.iter().find_map(|candidate| {
        (candidate.member_index == member_index
            && candidate.symbol.strip_prefix("__imp_") == Some(import.symbol))
        .then_some(candidate.symbol)
    }))
}

fn scan_link_object_symbols<'a>(
    object: &'a [u8],
    format: ObjectFormat,
    referenced: &mut Vector<&'a str>,
    defined: &mut Vector<&'a str>,
) -> Result<()> {
    if format == ObjectFormat::Elf64 {
        let inventory = inventory_x86_64_elf_symbols(object)
            .map_err(|error| anyhow!("could not inventory ELF symbols: {}", error))?;
        for definition in inventory.definitions() {
            if !defined
                .iter()
                .any(|existing| *existing == definition.symbol)
            {
                defined
                    .try_push(definition.symbol)
                    .map_err(|_| anyhow!("defined-symbol capacity exceeded"))?;
            }
        }
        for symbol in inventory.references() {
            if !referenced.iter().any(|existing| existing == symbol) {
                referenced
                    .try_push(symbol)
                    .map_err(|_| anyhow!("referenced-symbol capacity exceeded"))?;
            }
        }
        return Ok(());
    }
    let inventory = inventory_x86_64_coff_symbols(object)
        .map_err(|error| anyhow!("could not inventory COFF symbols: {}", error))?;
    for symbol in inventory.symbols() {
        let symbol = symbol.map_err(|error| anyhow!("could not read COFF symbol: {}", error))?;
        match symbol.kind {
            CoffObjectSymbolKind::Definition => {
                if !defined.iter().any(|existing| *existing == symbol.name) {
                    defined
                        .try_push(symbol.name)
                        .map_err(|_| anyhow!("defined-symbol capacity exceeded"))?;
                }
                if let Some(fallback) = symbol.fallback
                    && !referenced.iter().any(|existing| *existing == fallback)
                {
                    referenced
                        .try_push(fallback)
                        .map_err(|_| anyhow!("referenced-symbol capacity exceeded"))?;
                }
            }
            CoffObjectSymbolKind::Reference => {
                if !referenced.iter().any(|existing| *existing == symbol.name) {
                    referenced
                        .try_push(symbol.name)
                        .map_err(|_| anyhow!("referenced-symbol capacity exceeded"))?;
                }
            }
        }
    }
    Ok(())
}

fn scan_link_object_symbols_owned(
    object: &[u8],
    format: ObjectFormat,
    referenced: &mut Vector<Text>,
    defined: &mut Vector<Text>,
) -> Result<()> {
    if format == ObjectFormat::Elf64 {
        let inventory = inventory_x86_64_elf_symbols(object)
            .map_err(|error| anyhow!("could not inventory ELF symbols: {}", error))?;
        for definition in inventory.definitions() {
            push_owned_symbol(
                defined,
                definition.symbol,
                "defined-symbol capacity exceeded",
            )?;
        }
        for symbol in inventory.references() {
            push_owned_symbol(referenced, symbol, "referenced-symbol capacity exceeded")?;
        }
        return Ok(());
    }
    let inventory = inventory_x86_64_coff_symbols(object)
        .map_err(|error| anyhow!("could not inventory COFF symbols: {}", error))?;
    for symbol in inventory.symbols() {
        let symbol = symbol.map_err(|error| anyhow!("could not read COFF symbol: {}", error))?;
        match symbol.kind {
            CoffObjectSymbolKind::Definition => {
                push_owned_symbol(defined, symbol.name, "defined-symbol capacity exceeded")?;
                if let Some(fallback) = symbol.fallback {
                    push_owned_symbol(referenced, fallback, "referenced-symbol capacity exceeded")?;
                }
            }
            CoffObjectSymbolKind::Reference => push_owned_symbol(
                referenced,
                symbol.name,
                "referenced-symbol capacity exceeded",
            )?,
        }
    }
    Ok(())
}

fn push_owned_symbol(symbols: &mut Vector<Text>, symbol: &str, capacity_error: &str) -> Result<()> {
    if !symbols.iter().any(|existing| existing.as_str() == symbol) {
        symbols
            .try_push(Text::from(symbol))
            .map_err(|_| anyhow!(capacity_error))?;
    }
    Ok(())
}

fn decode_link_inputs<'data, 'relocations, 'definitions>(
    objects: &[&'data [u8]],
    object_archive_group: &[u16],
    object_archive_member: &[u16],
    object_import_alias: &[Option<&'data str>],
    format: ObjectFormat,
    relocation_arenas: &'relocations mut [[LinkRelocation<'data>; MAX_LINK_RELOCATIONS]],
    definition_arenas: &'definitions mut [[LinkDefinition<'data>; MAX_LINK_DEFINITIONS]],
) -> Result<DecodedLinkInputs<'data, 'relocations, 'definitions>> {
    if objects.len() != object_archive_group.len()
        || objects.len() != object_archive_member.len()
        || objects.len() != object_import_alias.len()
    {
        return Err(anyhow!("link input origin count mismatch"));
    }
    let mut inputs = Vector::with_capacity(relocation_arenas.len())
        .map_err(|_| anyhow!("could not allocate decoded link input list"))?;
    let mut archive_group = Vector::with_capacity(relocation_arenas.len())
        .map_err(|_| anyhow!("could not allocate decoded link origin list"))?;
    let mut archive_member = Vector::with_capacity(relocation_arenas.len())
        .map_err(|_| anyhow!("could not allocate decoded link member list"))?;
    let mut source_object = Vector::with_capacity(relocation_arenas.len())
        .map_err(|_| anyhow!("could not allocate decoded source-object list"))?;
    let mut comdat_selection = Vector::with_capacity(relocation_arenas.len())
        .map_err(|_| anyhow!("could not allocate decoded COMDAT list"))?;
    let mut remaining_arenas = relocation_arenas;
    let mut remaining_definitions = definition_arenas;
    for (object_index, object) in objects.iter().enumerate() {
        let coff_short_import = match format {
            ObjectFormat::Coff => x86_64_coff_short_import(object)
                .map_err(|error| anyhow!("COFF object {} short import: {}", object_index, error))?,
            ObjectFormat::Elf64 => None,
        };
        let coff_comdat_sections = match format {
            ObjectFormat::Coff if coff_short_import.is_none() => Some(
                inventory_x86_64_coff_comdat_sections(object).map_err(|error| {
                    anyhow!("COFF object {} COMDAT inventory: {}", object_index, error)
                })?,
            ),
            ObjectFormat::Coff | ObjectFormat::Elf64 => None,
        };
        let text_fragment_count = match format {
            ObjectFormat::Coff if coff_short_import.is_some() => 1,
            ObjectFormat::Coff => x86_64_coff_text_fragment_count(object).map_err(|error| {
                anyhow!(
                    "COFF object {} archive group {} member {} text fragment count: {}",
                    object_index,
                    object_archive_group[object_index],
                    object_archive_member[object_index],
                    error
                )
            })?,
            ObjectFormat::Elf64 => 1,
        };
        let readonly_fragment_count = match format {
            ObjectFormat::Coff if coff_short_import.is_some() => 0,
            ObjectFormat::Coff => x86_64_coff_section_identity_readonly_fragment_count(
                object,
                coff_comdat_sections
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing COFF COMDAT inventory"))?,
            )
            .map_err(|error| {
                anyhow!(
                    "COFF object {} read-only fragment count: {}",
                    object_index,
                    error
                )
            })?,
            ObjectFormat::Elf64 => 0,
        };
        let fragment_count = text_fragment_count
            .checked_add(readonly_fragment_count)
            .ok_or_else(|| anyhow!("expanded link fragment count overflow"))?;
        if inputs
            .len()
            .checked_add(fragment_count)
            .unwrap_or(usize::MAX)
            > MAX_LINK_FRAGMENTS
        {
            return Err(anyhow!("expanded link fragment capacity exceeded"));
        }
        for fragment_index in 0..fragment_count {
            let (arena, rest) = remaining_arenas
                .split_first_mut()
                .ok_or_else(|| anyhow!("link relocation arena count mismatch"))?;
            let (definitions, definition_rest) = remaining_definitions
                .split_first_mut()
                .ok_or_else(|| anyhow!("link definition arena count mismatch"))?;
            let (input, selection_policy) = match format {
                ObjectFormat::Coff if coff_short_import.is_some() => {
                    let mut input = decode_x86_64_coff_short_import_with_alias(
                        object,
                        object_import_alias[object_index],
                        arena,
                    )
                    .map_err(|error| {
                        anyhow!(
                            "COFF object {} short import decode: {}",
                            object_index,
                            error
                        )
                    })?
                    .ok_or_else(|| anyhow!("COFF short import changed after inventory"))?;
                    if coff_short_import
                        .is_some_and(|import| import.kind == CoffShortImportKind::Code)
                        && let Some(alias) = object_import_alias[object_index]
                    {
                        definitions[0] = LinkDefinition {
                            symbol: alias,
                            target: LinkDefinitionTarget::PeImportAddress,
                        };
                        input.additional_definitions = &definitions[..1];
                    }
                    (input, CoffTextComdatSelection::None)
                }
                ObjectFormat::Coff if fragment_index < text_fragment_count => {
                    let inventory = coff_comdat_sections
                        .as_ref()
                        .ok_or_else(|| anyhow!("missing COFF COMDAT inventory"))?;
                    (
                        decode_x86_64_coff_text_fragment_with_section_identities_from_inventory(
                            object,
                            fragment_index,
                            inventory,
                            u16::try_from(object_index + 1)
                                .map_err(|_| anyhow!("COFF source-object identity overflow"))?,
                            arena,
                            definitions,
                        )
                        .map_err(|error| {
                            anyhow!(
                                "COFF object {} archive group {} member {} text fragment {}: {}",
                                object_index,
                                object_archive_group[object_index],
                                object_archive_member[object_index],
                                fragment_index,
                                error
                            )
                        })?,
                        x86_64_coff_text_fragment_comdat_selection_from_inventory(
                            object,
                            fragment_index,
                            inventory,
                        )
                        .map_err(|error| {
                            anyhow!(
                                "COFF object {} archive group {} member {} text fragment {} selection: {}",
                                object_index,
                                object_archive_group[object_index],
                                object_archive_member[object_index],
                                fragment_index,
                                error
                            )
                        })?,
                    )
                }
                ObjectFormat::Coff => {
                    let decoded = decode_x86_64_coff_section_identity_readonly_fragment(
                        object,
                        fragment_index - text_fragment_count,
                        coff_comdat_sections
                            .as_ref()
                            .ok_or_else(|| anyhow!("missing COFF COMDAT inventory"))?,
                        u16::try_from(object_index + 1)
                            .map_err(|_| anyhow!("COFF source-object identity overflow"))?,
                        definitions,
                    )
                    .map_err(|error| {
                        let readonly_index = fragment_index - text_fragment_count;
                        anyhow!(
                            "COFF object {} archive group {} member {} read-only fragment {}: {}",
                            object_index,
                            object_archive_group[object_index],
                            object_archive_member[object_index],
                            readonly_index,
                            error
                        )
                    })?;
                    (decoded.input, decoded.selection)
                }
                ObjectFormat::Elf64 => (
                    decode_x86_64_elf_with_definitions(object, arena, definitions)
                        .map_err(mrml_error::message)?,
                    CoffTextComdatSelection::None,
                ),
            };
            inputs
                .try_push(input)
                .map_err(|_| anyhow!("could not allocate decoded link input list"))?;
            archive_group
                .try_push(object_archive_group[object_index])
                .map_err(|_| anyhow!("could not allocate decoded link origin list"))?;
            archive_member
                .try_push(object_archive_member[object_index])
                .map_err(|_| anyhow!("could not allocate decoded link member list"))?;
            source_object
                .try_push(object_index)
                .map_err(|_| anyhow!("could not allocate decoded source-object list"))?;
            comdat_selection
                .try_push(selection_policy)
                .map_err(|_| anyhow!("could not allocate decoded COMDAT list"))?;
            remaining_arenas = rest;
            remaining_definitions = definition_rest;
        }
    }
    Ok(DecodedLinkInputs {
        inputs,
        archive_group,
        archive_member,
        source_object,
        comdat_selection,
    })
}

fn definition_arenas<'a>(
    count: usize,
) -> Result<Vector<[LinkDefinition<'a>; MAX_LINK_DEFINITIONS]>> {
    let mut arenas = Vector::with_capacity(count)
        .map_err(|_| anyhow!("could not allocate link definition arenas"))?;
    for _ in 0..count {
        arenas
            .try_push(
                [LinkDefinition {
                    symbol: "unused",
                    target: LinkDefinitionTarget::Text(0),
                }; MAX_LINK_DEFINITIONS],
            )
            .map_err(|_| anyhow!("could not allocate link definition arenas"))?;
    }
    Ok(arenas)
}

fn relocation_arenas<'a>(
    count: usize,
) -> Result<Vector<[LinkRelocation<'a>; MAX_LINK_RELOCATIONS]>> {
    let mut arenas = Vector::with_capacity(count)
        .map_err(|_| anyhow!("could not allocate link relocation arenas"))?;
    for _ in 0..count {
        arenas
            .try_push(
                [LinkRelocation {
                    offset: 0,
                    target: LinkRelocationTarget::Symbol("unused"),
                    addend: 0,
                }; MAX_LINK_RELOCATIONS],
            )
            .map_err(|_| anyhow!("could not allocate link relocation arenas"))?;
    }
    Ok(arenas)
}

fn expanded_fragment_count(
    objects: &[&[u8]],
    archive_group: &[u16],
    archive_member: &[u16],
    format: ObjectFormat,
) -> Result<usize> {
    if objects.len() != archive_group.len() || objects.len() != archive_member.len() {
        return Err(anyhow!("link input origin count mismatch"));
    }
    let mut count = 0usize;
    for (object_index, object) in objects.iter().enumerate() {
        let object_fragments =
            match format {
                ObjectFormat::Coff => {
                    if x86_64_coff_short_import(object)
                        .map_err(|error| {
                            anyhow!("COFF object {} short import: {}", object_index, error)
                        })?
                        .is_some()
                    {
                        1
                    } else {
                        let inventory =
                            inventory_x86_64_coff_comdat_sections(object).map_err(|error| {
                                anyhow!("COFF object {} COMDAT inventory: {}", object_index, error)
                            })?;
                        x86_64_coff_text_fragment_count(object)
                    .map_err(|error| {
                        anyhow!(
                            "COFF object {} archive group {} member {} text fragment count: {}",
                            object_index, archive_group[object_index], archive_member[object_index],
                            error
                        )
                    })?
                    .checked_add(
                        x86_64_coff_section_identity_readonly_fragment_count(object, &inventory)
                            .map_err(|error| {
                                anyhow!(
                                    "COFF object {} read-only fragment count: {}",
                                    object_index,
                                    error
                                )
                            })?,
                    )
                    .ok_or_else(|| anyhow!("expanded link fragment count overflow"))?
                    }
                }
                ObjectFormat::Elf64 => 1,
            };
        count = count
            .checked_add(object_fragments)
            .ok_or_else(|| anyhow!("expanded link fragment count overflow"))?;
        if count > MAX_LINK_FRAGMENTS {
            return Err(anyhow!("expanded link fragment capacity exceeded"));
        }
    }
    Ok(count)
}

fn selected_link_inputs<'data, 'relocations, 'definitions>(
    inputs: &[LinkInput<'data, 'relocations, 'definitions>],
    archive_group: &[u16],
    archive_member: &[u16],
    source_object: &[usize],
    comdat_selection: &[CoffTextComdatSelection],
    entry: &str,
) -> Result<SelectedLinkInputs<'data, 'relocations, 'definitions>> {
    if inputs.len() != source_object.len() || inputs.len() != comdat_selection.len() {
        return Err(anyhow!("decoded source-object count mismatch"));
    }
    let selection =
        select_ordered_static_link_members(inputs, archive_group, archive_member, entry)
            .map_err(|error| anyhow!("could not select static link members: {}", error))?;
    let mut selected: Vector<LinkInput<'data, 'relocations, 'definitions>> =
        Vector::with_capacity(inputs.len())
            .map_err(|_| anyhow!("could not allocate selected link input list"))?;
    let mut selected_group = Vector::with_capacity(inputs.len())
        .map_err(|_| anyhow!("could not allocate selected link origin list"))?;
    let mut selected_member = Vector::with_capacity(inputs.len())
        .map_err(|_| anyhow!("could not allocate selected link member list"))?;
    let mut selected_comdat = Vector::with_capacity(selection.indices().len())
        .map_err(|_| anyhow!("could not allocate selected COMDAT list"))?;
    let mut section_rebindings = Vector::with_capacity(inputs.len())
        .map_err(|_| anyhow!("could not allocate selected COFF section rebindings"))?;
    let mut selected_source_object = Vector::with_capacity(inputs.len())
        .map_err(|_| anyhow!("could not allocate selected source-object list"))?;
    for index in selection.indices() {
        let current_is_internal = matches!(
            inputs[*index].symbol_target,
            LinkDefinitionTarget::CoffTextSection { .. } | LinkDefinitionTarget::CoffSection { .. }
        );
        if let Some(earlier) = (!current_is_internal)
            .then(|| {
                selected.iter().position(|earlier| {
                    !matches!(
                        earlier.symbol_target,
                        LinkDefinitionTarget::CoffTextSection { .. }
                            | LinkDefinitionTarget::CoffSection { .. }
                    ) && earlier.symbol == inputs[*index].symbol
                })
            })
            .flatten()
        {
            let earlier_selection = selected_comdat[earlier];
            let current_selection = comdat_selection[*index];
            if let Some((effective_selection, replace)) = resolve_duplicate_coff_definition(
                selected[earlier],
                earlier_selection,
                inputs[*index],
                current_selection,
            ) {
                record_coff_section_rebinding(
                    &mut section_rebindings,
                    selected[earlier],
                    inputs[*index],
                    replace,
                )?;
                if replace {
                    selected[earlier] = inputs[*index];
                    selected_group[earlier] = archive_group[*index];
                    selected_member[earlier] = archive_member[*index];
                    selected_source_object[earlier] = source_object[*index];
                }
                selected_comdat[earlier] = effective_selection;
                continue;
            }
            return Err(anyhow!(
                "incompatible duplicate COFF definition {}: source object {} uses {:?}, source object {} uses {:?}",
                inputs[*index].symbol,
                selected_source_object[earlier],
                earlier_selection,
                source_object[*index],
                current_selection
            ));
        }
        selected
            .try_push(inputs[*index])
            .map_err(|_| anyhow!("could not allocate selected link input list"))?;
        selected_group
            .try_push(archive_group[*index])
            .map_err(|_| anyhow!("could not allocate selected link origin list"))?;
        selected_member
            .try_push(archive_member[*index])
            .map_err(|_| anyhow!("could not allocate selected link member list"))?;
        selected_comdat
            .try_push(comdat_selection[*index])
            .map_err(|_| anyhow!("could not allocate selected COMDAT list"))?;
        selected_source_object
            .try_push(source_object[*index])
            .map_err(|_| anyhow!("could not allocate selected source-object list"))?;
    }
    Ok(SelectedLinkInputs {
        inputs: selected,
        archive_group: selected_group,
        archive_member: selected_member,
        source_object: selected_source_object,
        comdat_selection: selected_comdat,
        section_rebindings,
    })
}

fn retain_exact_readonly_relocation_targets<'data, 'relocations, 'definitions>(
    inputs: &[LinkInput<'data, 'relocations, 'definitions>],
    archive_group: &[u16],
    archive_member: &[u16],
    source_object: &[usize],
    comdat_selection: &[CoffTextComdatSelection],
    selected: &mut SelectedLinkInputs<'data, 'relocations, 'definitions>,
    relocations: &[PeReadonlyAbsoluteRelocation<'_>],
) -> Result<bool> {
    if inputs.len() != archive_group.len()
        || inputs.len() != archive_member.len()
        || inputs.len() != source_object.len()
        || inputs.len() != comdat_selection.len()
    {
        return Err(anyhow!("decoded exact-section origin count mismatch"));
    }
    let mut changed = false;
    for relocation in relocations {
        let Some(identity) = relocation.target_identity else {
            continue;
        };
        let already_selected = selected.inputs.iter().any(|input| {
            matches!(input.symbol_target, LinkDefinitionTarget::CoffTextSection { identity: candidate, .. } | LinkDefinitionTarget::CoffSection { identity: candidate, .. } if candidate == identity)
                || input.additional_definitions.iter().any(|definition| {
                    matches!(definition.target, LinkDefinitionTarget::CoffTextSection { identity: candidate, .. } | LinkDefinitionTarget::CoffSection { identity: candidate, .. } if candidate == identity)
                })
        });
        if already_selected {
            continue;
        }
        let Some(index) = inputs.iter().position(|input| {
            matches!(input.symbol_target, LinkDefinitionTarget::CoffTextSection { identity: candidate, .. } | LinkDefinitionTarget::CoffSection { identity: candidate, .. } if candidate == identity)
                || input.additional_definitions.iter().any(|definition| {
                    matches!(definition.target, LinkDefinitionTarget::CoffTextSection { identity: candidate, .. } | LinkDefinitionTarget::CoffSection { identity: candidate, .. } if candidate == identity)
                })
        }) else {
            continue;
        };
        changed |= retain_input_archive_member(
            inputs,
            archive_group,
            archive_member,
            source_object,
            comdat_selection,
            selected,
            index,
        )?;
    }
    Ok(changed)
}

fn retain_input_archive_member<'data, 'relocations, 'definitions>(
    inputs: &[LinkInput<'data, 'relocations, 'definitions>],
    archive_group: &[u16],
    archive_member: &[u16],
    source_object: &[usize],
    comdat_selection: &[CoffTextComdatSelection],
    selected: &mut SelectedLinkInputs<'data, 'relocations, 'definitions>,
    target_index: usize,
) -> Result<bool> {
    if inputs.len() != archive_group.len()
        || inputs.len() != archive_member.len()
        || inputs.len() != source_object.len()
        || inputs.len() != comdat_selection.len()
    {
        return Err(anyhow!("decoded archive member projection count mismatch"));
    }
    let group = archive_group[target_index];
    let member = archive_member[target_index];
    let mut changed = false;
    for index in 0..inputs.len() {
        if if group == 0 {
            index != target_index
        } else {
            archive_group[index] != group || archive_member[index] != member
        } {
            continue;
        }
        if selected
            .inputs
            .iter()
            .zip(selected.source_object.iter())
            .any(|(selected_input, selected_source)| {
                *selected_source == source_object[index]
                    && selected_input.symbol == inputs[index].symbol
                    && selected_input.symbol_target == inputs[index].symbol_target
                    && selected_input.text.as_ptr() == inputs[index].text.as_ptr()
                    && selected_input.text.len() == inputs[index].text.len()
            })
        {
            continue;
        }
        let current_is_internal = matches!(
            inputs[index].symbol_target,
            LinkDefinitionTarget::CoffTextSection { .. } | LinkDefinitionTarget::CoffSection { .. }
        );
        if let Some(earlier) = (!current_is_internal)
            .then(|| {
                selected.inputs.iter().position(|candidate| {
                    !matches!(
                        candidate.symbol_target,
                        LinkDefinitionTarget::CoffTextSection { .. }
                            | LinkDefinitionTarget::CoffSection { .. }
                    ) && candidate.symbol == inputs[index].symbol
                })
            })
            .flatten()
        {
            let earlier_selection = selected.comdat_selection[earlier];
            let current_selection = comdat_selection[index];
            let earlier_input = selected.inputs[earlier];
            let Some((effective_selection, replace)) = resolve_duplicate_coff_definition(
                earlier_input,
                earlier_selection,
                inputs[index],
                current_selection,
            ) else {
                return Err(anyhow!(
                    "incompatible retained COFF definition {}: source object {} uses {:?}, source object {} uses {:?}",
                    inputs[index].symbol,
                    selected.source_object[earlier],
                    earlier_selection,
                    source_object[index],
                    current_selection
                ));
            };
            record_coff_section_rebinding(
                &mut selected.section_rebindings,
                earlier_input,
                inputs[index],
                replace,
            )?;
            if replace {
                selected.inputs[earlier] = inputs[index];
                selected.archive_group[earlier] = archive_group[index];
                selected.archive_member[earlier] = archive_member[index];
                selected.source_object[earlier] = source_object[index];
                changed = true;
            }
            selected.comdat_selection[earlier] = effective_selection;
            continue;
        }
        selected
            .inputs
            .try_push(inputs[index])
            .map_err(|_| anyhow!("selected archive dependency capacity exceeded"))?;
        selected
            .archive_group
            .try_push(archive_group[index])
            .map_err(|_| anyhow!("selected archive origin capacity exceeded"))?;
        selected
            .archive_member
            .try_push(archive_member[index])
            .map_err(|_| anyhow!("selected archive member capacity exceeded"))?;
        selected
            .source_object
            .try_push(source_object[index])
            .map_err(|_| anyhow!("selected archive source capacity exceeded"))?;
        selected
            .comdat_selection
            .try_push(comdat_selection[index])
            .map_err(|_| anyhow!("selected archive COMDAT capacity exceeded"))?;
        changed = true;
    }
    Ok(changed)
}

fn retain_named_code_targets<'data, 'relocations, 'definitions>(
    inputs: &[LinkInput<'data, 'relocations, 'definitions>],
    archive_group: &[u16],
    archive_member: &[u16],
    source_object: &[usize],
    comdat_selection: &[CoffTextComdatSelection],
    selected: &mut SelectedLinkInputs<'data, 'relocations, 'definitions>,
    frontier_start: usize,
) -> Result<bool> {
    let mut targets = Vector::with_capacity(MAX_LINK_INPUTS)
        .map_err(|_| anyhow!("could not allocate named archive dependency frontier"))?;
    let frontier_end = selected.inputs.len();
    let frontier = selected
        .inputs
        .get(frontier_start..frontier_end)
        .ok_or_else(|| anyhow!("named archive dependency frontier is invalid"))?;
    for input in frontier {
        for relocation in input.relocations {
            let symbol = match relocation.target {
                LinkRelocationTarget::Symbol(symbol)
                | LinkRelocationTarget::GotPcRelativeSymbol(symbol)
                | LinkRelocationTarget::RequiredSymbol(symbol) => symbol,
                _ => continue,
            };
            let already_defined = selected.inputs.iter().any(|input| {
                core::iter::once(LinkDefinition {
                    symbol: input.symbol,
                    target: input.symbol_target,
                })
                .chain(input.additional_definitions.iter().copied())
                .any(|definition| {
                    definition.symbol == symbol
                        && !matches!(
                            definition.target,
                            LinkDefinitionTarget::CoffTextSection { .. }
                                | LinkDefinitionTarget::CoffSection { .. }
                        )
                })
            });
            if already_defined {
                continue;
            }
            let Some(target) = inputs.iter().position(|input| {
                core::iter::once(LinkDefinition {
                    symbol: input.symbol,
                    target: input.symbol_target,
                })
                .chain(input.additional_definitions.iter().copied())
                .any(|definition| {
                    definition.symbol == symbol
                        && !matches!(
                            definition.target,
                            LinkDefinitionTarget::CoffTextSection { .. }
                                | LinkDefinitionTarget::CoffSection { .. }
                        )
                })
            }) else {
                continue;
            };
            let same_member = |candidate: usize| {
                if archive_group[target] == 0 {
                    candidate == target
                } else {
                    archive_group[candidate] == archive_group[target]
                        && archive_member[candidate] == archive_member[target]
                }
            };
            if targets.iter().copied().any(same_member) {
                continue;
            }
            targets
                .try_push(target)
                .map_err(|_| anyhow!("named archive dependency frontier capacity exceeded"))?;
        }
    }
    let mut changed = false;
    for target in targets {
        changed |= retain_input_archive_member(
            inputs,
            archive_group,
            archive_member,
            source_object,
            comdat_selection,
            selected,
            target,
        )?;
    }
    Ok(changed)
}

fn retain_writable_relocation_targets<'data, 'relocations, 'definitions>(
    inputs: &[LinkInput<'data, 'relocations, 'definitions>],
    archive_group: &[u16],
    archive_member: &[u16],
    source_object: &[usize],
    comdat_selection: &[CoffTextComdatSelection],
    selected: &mut SelectedLinkInputs<'data, 'relocations, 'definitions>,
    writable_data: &[PeWritableData<'_, '_>],
) -> Result<bool> {
    let mut changed = false;
    for relocation in writable_data.iter().flat_map(|data| data.relocations) {
        let target_index = match relocation.target {
            PeWritableRelocationTarget::CoffSection { identity, .. } => {
                let defines_identity = |input: &LinkInput<'_, '_, '_>| {
                    matches!(input.symbol_target, LinkDefinitionTarget::CoffTextSection { identity: candidate, .. } | LinkDefinitionTarget::CoffSection { identity: candidate, .. } if candidate == identity)
                        || input.additional_definitions.iter().any(|definition| {
                            matches!(definition.target, LinkDefinitionTarget::CoffTextSection { identity: candidate, .. } | LinkDefinitionTarget::CoffSection { identity: candidate, .. } if candidate == identity)
                        })
                };
                if selected.inputs.iter().any(defines_identity) {
                    continue;
                }
                inputs.iter().position(defines_identity)
            }
            PeWritableRelocationTarget::TextSymbol(symbol) => {
                let code_definitions = |input: &LinkInput<'data, 'relocations, 'definitions>| {
                    core::iter::once(LinkDefinition {
                        symbol: input.symbol,
                        target: input.symbol_target,
                    })
                    .chain(input.additional_definitions.iter().copied())
                    .filter(move |definition| {
                        definition.symbol == symbol
                            && matches!(
                                definition.target,
                                LinkDefinitionTarget::Text(_)
                                    | LinkDefinitionTarget::CoffTextSection { .. }
                            )
                    })
                };
                if selected
                    .inputs
                    .iter()
                    .any(|input| code_definitions(input).next().is_some())
                {
                    continue;
                }
                let mut global = None;
                let mut typed = None;
                let mut ambiguous_typed = false;
                for (index, input) in inputs.iter().enumerate() {
                    for definition in code_definitions(input) {
                        match definition.target {
                            LinkDefinitionTarget::Text(_) => {
                                if global.is_none() {
                                    global = Some(index);
                                }
                            }
                            LinkDefinitionTarget::CoffTextSection { .. } => match typed {
                                None => typed = Some((index, definition.target)),
                                Some((_, target)) if target == definition.target => {}
                                Some(_) => ambiguous_typed = true,
                            },
                            _ => unreachable!(),
                        }
                    }
                }
                global.or_else(|| (!ambiguous_typed).then_some(typed?.0))
            }
            PeWritableRelocationTarget::Readonly { .. }
            | PeWritableRelocationTarget::TlsSection { .. }
            | PeWritableRelocationTarget::WritableSection { .. }
            | PeWritableRelocationTarget::Relative32WritableSection { .. }
            | PeWritableRelocationTarget::WritableSymbol(_) => None,
        };
        let Some(target_index) = target_index else {
            continue;
        };
        changed |= retain_input_archive_member(
            inputs,
            archive_group,
            archive_member,
            source_object,
            comdat_selection,
            selected,
            target_index,
        )?;
    }
    Ok(changed)
}

fn selected_runtime_functions<'data>(
    objects: &[&'data [u8]],
    archive_group: &[u16],
    archive_member: &[u16],
    selected: &SelectedLinkInputs<'_, '_, '_>,
    arena: &mut [PeRuntimeFunction<'data>; MAX_PE_RUNTIME_FUNCTIONS],
) -> Result<Vector<PeRuntimeFunction<'data>>> {
    let mut runtime_functions = Vector::with_capacity(MAX_PE_RUNTIME_FUNCTIONS)
        .map_err(|_| anyhow!("could not allocate selected runtime-function list"))?;
    for object_index in 0..objects.len() {
        let selected_object = selected
            .source_object
            .iter()
            .any(|source| *source == object_index);
        if selected_object {
            if x86_64_coff_short_import(objects[object_index])
                .map_err(|error| {
                    anyhow!(
                        "COFF object {} selected short import: {}",
                        object_index,
                        error
                    )
                })?
                .is_some()
            {
                continue;
            }
            for function in decode_x86_64_coff_runtime_functions_with_section_identities(
                objects[object_index],
                u16::try_from(object_index + 1)
                    .map_err(|_| anyhow!("COFF source-object identity overflow"))?,
                arena,
            )
            .map_err(|error| {
                anyhow!(
                    "COFF object {} archive group {} member {} runtime-function decode: {}",
                    object_index,
                    archive_group[object_index],
                    archive_member[object_index],
                    error
                )
            })? {
                let retained = selected
                    .inputs
                    .iter()
                    .zip(selected.source_object.iter())
                    .any(|(input, source)| {
                        if *source != object_index {
                            return false;
                        }
                        match function.begin_identity {
                            Some(identity) => {
                                matches!(
                                    input.symbol_target,
                                    LinkDefinitionTarget::CoffTextSection {
                                        identity: candidate,
                                        ..
                                    } if candidate == identity
                                ) || input.additional_definitions.iter().any(|definition| {
                                    matches!(
                                        definition.target,
                                        LinkDefinitionTarget::CoffTextSection {
                                            identity: candidate,
                                            ..
                                        } if candidate == identity
                                    )
                                })
                            }
                            None => {
                                input.symbol == function.begin_symbol
                                    || input.additional_definitions.iter().any(|definition| {
                                        definition.symbol == function.begin_symbol
                                    })
                            }
                        }
                    });
                if !retained {
                    continue;
                }
                if runtime_functions.len() == MAX_PE_RUNTIME_FUNCTIONS {
                    return Err(anyhow!(
                        "selected PE runtime-function count exceeds {}",
                        MAX_PE_RUNTIME_FUNCTIONS
                    ));
                }
                runtime_functions
                    .try_push(*function)
                    .map_err(|_| anyhow!("could not allocate selected runtime-function list"))?;
            }
        }
    }
    Ok(runtime_functions)
}

fn writable_relocation_arenas<'a>(
    count: usize,
) -> Result<Vector<[PeWritableRelocation<'a>; MAX_LINK_RELOCATIONS]>> {
    let mut arenas = Vector::with_capacity(count)
        .map_err(|_| anyhow!("could not allocate writable relocation arenas"))?;
    for _ in 0..count {
        arenas
            .try_push(
                [PeWritableRelocation {
                    offset: 0,
                    target: PeWritableRelocationTarget::Readonly {
                        owner: "unused",
                        offset: 0,
                    },
                }; MAX_LINK_RELOCATIONS],
            )
            .map_err(|_| anyhow!("could not allocate writable relocation arenas"))?;
    }
    Ok(arenas)
}

fn writable_fragment_count(objects: &[&[u8]]) -> Result<usize> {
    let mut count = 0usize;
    for (object_index, object) in objects.iter().enumerate() {
        if x86_64_coff_short_import(object)
            .map_err(|error| {
                anyhow!(
                    "COFF object {} writable short import: {}",
                    object_index,
                    error
                )
            })?
            .is_some()
        {
            continue;
        }
        count = count
            .checked_add(
                x86_64_coff_writable_section_count(object)
                    .map_err(|_| anyhow!("could not count writable COFF fragments"))?,
            )
            .ok_or_else(|| anyhow!("writable fragment count overflow"))?;
    }
    if count > MAX_LINK_INPUTS {
        return Err(anyhow!("too many writable COFF fragments: {count}"));
    }
    Ok(count)
}

fn selected_writable_data<'data, 'relocations>(
    objects: &[&'data [u8]],
    archive_group: &[u16],
    archive_member: &[u16],
    archive_indexed: &[bool],
    selected: &SelectedLinkInputs<'data, '_, '_>,
    arenas: &'relocations mut [[PeWritableRelocation<'data>; MAX_LINK_RELOCATIONS]],
) -> Result<Vector<PeWritableData<'data, 'relocations>>> {
    if objects.len() != archive_indexed.len() {
        return Err(anyhow!("link index-presence count mismatch"));
    }
    let mut output = Vector::with_capacity(arenas.len())
        .map_err(|_| anyhow!("could not allocate selected writable data list"))?;
    let mut remaining = arenas;
    for object_index in 0..objects.len() {
        if x86_64_coff_short_import(objects[object_index])
            .map_err(|error| {
                anyhow!(
                    "COFF object {} selected writable short import: {}",
                    object_index,
                    error
                )
            })?
            .is_some()
        {
            continue;
        }
        let group = archive_group[object_index];
        let member = archive_member[object_index];
        let mut owner = selected
            .inputs
            .iter()
            .zip(
                selected
                    .archive_group
                    .iter()
                    .zip(selected.archive_member.iter()),
            )
            .find(|(_, (selected_group, selected_member))| {
                **selected_group == group && **selected_member == member
            })
            .map(|(input, _)| input.symbol);
        if owner.is_none() && archive_indexed[object_index] {
            let inventory =
                inventory_x86_64_coff_symbols(objects[object_index]).map_err(|error| {
                    anyhow!("COFF object {} symbol inventory: {}", object_index, error)
                })?;
            for symbol in inventory.symbols() {
                let symbol = symbol.map_err(|error| {
                    anyhow!("COFF object {} symbol inventory: {}", object_index, error)
                })?;
                if symbol.kind == CoffObjectSymbolKind::Definition {
                    owner = Some(symbol.name);
                    break;
                }
            }
        }
        if let Some(owner) = owner {
            let fragment_count = x86_64_coff_writable_section_count(objects[object_index])
                .map_err(|error| {
                    anyhow!(
                        "COFF object {} writable fragment count: {}",
                        object_index,
                        error
                    )
                })?;
            for fragment_index in 0..fragment_count {
                let (arena, rest) = remaining
                    .split_first_mut()
                    .ok_or_else(|| anyhow!("writable relocation arena count mismatch"))?;
                let data = decode_x86_64_coff_writable_data_fragment_with_section_identities(
                    objects[object_index],
                    fragment_index,
                    owner,
                    u16::try_from(object_index + 1)
                        .map_err(|_| anyhow!("COFF source-object identity overflow"))?,
                    arena,
                )
                .map_err(|error| {
                    anyhow!(
                        "COFF object {} writable fragment {}: {}",
                        object_index,
                        fragment_index,
                        error
                    )
                })?;
                output
                    .try_push(data)
                    .map_err(|_| anyhow!("could not allocate selected writable data list"))?;
                remaining = rest;
            }
        }
    }
    Ok(output)
}

fn selected_coff_section_length(
    selected: &SelectedLinkInputs<'_, '_, '_>,
    identity: CoffSectionIdentity,
) -> Result<Option<usize>> {
    let mut length = None;
    for input in &selected.inputs {
        let Some((candidate, is_text)) = typed_coff_input_section(*input)? else {
            continue;
        };
        if candidate != identity {
            continue;
        }
        if length.is_some() {
            return Err(anyhow!("selected COFF section identity is ambiguous"));
        }
        length = Some(if is_text {
            input.text.len()
        } else {
            input.readonly_data.len()
        });
    }
    Ok(length)
}

fn rebind_selected_readonly_comdat_target<'data>(
    selected: &SelectedLinkInputs<'data, '_, '_>,
    relocation: PeReadonlyAbsoluteRelocation<'data>,
) -> Result<PeReadonlyAbsoluteRelocation<'data>> {
    let Some(original) = relocation.target_identity else {
        return Ok(relocation);
    };
    if selected_coff_section_length(selected, original)?.is_some() {
        return Ok(relocation);
    }
    let mut rebound = original;
    for _ in 0..selected.section_rebindings.len() {
        let Some(rebinding) = selected
            .section_rebindings
            .iter()
            .find(|candidate| candidate.discarded == rebound)
        else {
            break;
        };
        rebound = rebinding.selected;
    }
    if rebound == original {
        return Ok(relocation);
    }
    if selected
        .section_rebindings
        .iter()
        .any(|candidate| candidate.discarded == rebound)
    {
        return Err(anyhow!("selected COFF section rebinding contains a cycle"));
    }
    let selected_length = selected_coff_section_length(selected, rebound)?.ok_or_else(|| {
        anyhow!(
            "selected COFF section rebinding target is undefined: object {}, section {}",
            rebound.object(),
            rebound.section()
        )
    })?;
    if relocation.target_offset > selected_length {
        return Err(anyhow!(
            "selected COFF section rebinding offset exceeds its target"
        ));
    }
    Ok(PeReadonlyAbsoluteRelocation {
        target_identity: Some(rebound),
        ..relocation
    })
}

fn contextualize_selected_readonly_target<'data>(
    selected: &SelectedLinkInputs<'data, '_, '_>,
    relocation: PeReadonlyAbsoluteRelocation<'data>,
) -> Result<PeReadonlyAbsoluteRelocation<'data>> {
    if relocation.target_identity.is_some() {
        return Ok(relocation);
    }
    let mut typed = None;
    for input in &selected.inputs {
        for definition in core::iter::once(LinkDefinition {
            symbol: input.symbol,
            target: input.symbol_target,
        })
        .chain(input.additional_definitions.iter().copied())
        {
            if definition.symbol != relocation.target_symbol {
                continue;
            }
            match definition.target {
                LinkDefinitionTarget::CoffSection { identity, .. } => match typed {
                    None => typed = Some(identity),
                    Some(candidate) if candidate == identity => {}
                    Some(_) => {
                        return Err(anyhow!(
                            "selected read-only relocation target section is ambiguous: {}",
                            relocation.target_symbol
                        ));
                    }
                },
                LinkDefinitionTarget::CoffTextSection { .. } => {}
                _ => return Ok(relocation),
            }
        }
    }
    Ok(PeReadonlyAbsoluteRelocation {
        target_identity: typed,
        ..relocation
    })
}

fn selected_readonly_absolute_relocations<'data>(
    objects: &[&'data [u8]],
    _archive_group: &[u16],
    _archive_member: &[u16],
    selected: &SelectedLinkInputs<'data, '_, '_>,
) -> Result<Vector<PeReadonlyAbsoluteRelocation<'data>>> {
    let mut output = Vector::with_capacity(MAX_PE_READONLY_RELOCATIONS)
        .map_err(|_| anyhow!("could not allocate selected COFF refptr list"))?;
    for object_index in 0..objects.len() {
        let selected_object = selected
            .source_object
            .iter()
            .any(|source| *source == object_index);
        if selected_object {
            if x86_64_coff_short_import(objects[object_index])
                .map_err(|error| {
                    anyhow!(
                        "COFF object {} selected read-only short import: {}",
                        object_index,
                        error
                    )
                })?
                .is_some()
            {
                continue;
            }
            let object = objects[object_index];
            let inventory = inventory_x86_64_coff_comdat_sections(object).map_err(|error| {
                anyhow!(
                    "COFF object {} selected-section inventory: {}",
                    object_index,
                    error
                )
            })?;
            let decoded =
                decode_x86_64_coff_readonly_absolute_relocations_with_section_identities_from_inventory(
                    object,
                    &inventory,
                    u16::try_from(object_index + 1)
                        .map_err(|_| anyhow!("COFF source-object identity overflow"))?,
                )
                    .map_err(|error| {
                        anyhow!(
                            "COFF object {} selected read-only relocations: {}",
                            object_index,
                            error
                        )
                    })?;
            for relocation in decoded.relocations() {
                let retained = selected
                    .inputs
                    .iter()
                    .zip(selected.source_object.iter())
                    .any(|(input, source)| {
                        if *source != object_index {
                            return false;
                        }
                        match relocation.readonly_identity {
                            Some(identity) => matches!(
                                input.symbol_target,
                                LinkDefinitionTarget::CoffSection {
                                    identity: candidate,
                                    ..
                                } if candidate == identity
                            ),
                            None => input.symbol == relocation.readonly_owner,
                        }
                    });
                if retained {
                    if output.len() == MAX_PE_READONLY_RELOCATIONS {
                        return Err(anyhow!("too many selected COFF readonly relocations"));
                    }
                    let relocation = contextualize_selected_readonly_target(selected, *relocation)?;
                    let relocation = rebind_selected_readonly_comdat_target(selected, relocation)?;
                    output
                        .try_push(relocation)
                        .map_err(|_| anyhow!("could not allocate selected COFF readonly list"))?;
                }
            }
        }
    }
    Ok(output)
}

fn collect_coff_weak_aliases<'data>(
    objects: &[&'data [u8]],
) -> Result<Vector<CoffWeakAlias<'data>>> {
    let mut aliases: Vector<CoffWeakAlias<'data>> = Vector::with_capacity(MAX_ARCHIVE_SYMBOLS)
        .map_err(|_| anyhow!("could not allocate COFF weak-alias inventory"))?;
    for (object_index, object) in objects.iter().copied().enumerate() {
        let inventory = inventory_x86_64_coff_symbols(object).map_err(|error| {
            anyhow!(
                "COFF object {} weak-alias inventory: {}",
                object_index,
                error
            )
        })?;
        for symbol in inventory.symbols() {
            let symbol = symbol.map_err(|error| {
                anyhow!("COFF object {} weak-alias symbol: {}", object_index, error)
            })?;
            let Some(fallback) = symbol.fallback else {
                continue;
            };
            if let Some(existing) = aliases
                .iter()
                .find(|existing| existing.alias == symbol.name)
            {
                if existing.fallback != fallback {
                    return Err(anyhow!("conflicting COFF weak alias {}", symbol.name));
                }
                continue;
            }
            aliases
                .try_push(CoffWeakAlias {
                    alias: symbol.name,
                    fallback,
                })
                .map_err(|_| anyhow!("COFF weak-alias capacity exceeded"))?;
        }
    }
    if aliases.iter().any(|alias| {
        aliases
            .iter()
            .any(|candidate| alias.fallback == candidate.alias)
    }) {
        return Err(anyhow!("chained COFF weak aliases are unsupported"));
    }
    Ok(aliases)
}

fn contextualize_coff_weak_aliases<'data, 'definitions, 'relocations>(
    inputs: &[LinkInput<'data, '_, 'definitions>],
    aliases: &[CoffWeakAlias<'data>],
    arenas: &'relocations mut [[LinkRelocation<'data>; MAX_LINK_RELOCATIONS]],
) -> Result<Vector<LinkInput<'data, 'relocations, 'definitions>>> {
    if inputs.len() != arenas.len() {
        return Err(anyhow!("weak-alias relocation arena count mismatch"));
    }
    let mut contextual = Vector::with_capacity(inputs.len())
        .map_err(|_| anyhow!("could not allocate weak-alias link inputs"))?;
    let mut remaining = arenas;
    for input in inputs {
        let (arena, rest) = remaining
            .split_first_mut()
            .ok_or_else(|| anyhow!("missing weak-alias relocation arena"))?;
        if input.relocations.len() > arena.len() {
            return Err(anyhow!("weak-alias relocation capacity exceeded"));
        }
        for (index, relocation) in input.relocations.iter().copied().enumerate() {
            let rewrite = |symbol: &'data str| {
                aliases
                    .iter()
                    .find(|alias| alias.alias == symbol)
                    .filter(|alias| {
                        !inputs.iter().any(|input| {
                            global_link_definitions(input)
                                .any(|definition| definition.symbol == alias.alias)
                        })
                    })
                    .map(|alias| alias.fallback)
            };
            arena[index] = LinkRelocation {
                target: match relocation.target {
                    LinkRelocationTarget::Symbol(symbol) => rewrite(symbol)
                        .map(LinkRelocationTarget::Symbol)
                        .unwrap_or(relocation.target),
                    LinkRelocationTarget::GotPcRelativeSymbol(symbol) => rewrite(symbol)
                        .map(LinkRelocationTarget::GotPcRelativeSymbol)
                        .unwrap_or(relocation.target),
                    LinkRelocationTarget::RequiredSymbol(symbol) => rewrite(symbol)
                        .map(LinkRelocationTarget::RequiredSymbol)
                        .unwrap_or(relocation.target),
                    LinkRelocationTarget::PeImageRelative(PeImageRelativeTarget::Symbol(
                        symbol,
                    )) => rewrite(symbol)
                        .map(|fallback| {
                            LinkRelocationTarget::PeImageRelative(PeImageRelativeTarget::Symbol(
                                fallback,
                            ))
                        })
                        .unwrap_or(relocation.target),
                    LinkRelocationTarget::PeAbsoluteAddress(PeImageRelativeTarget::Symbol(
                        symbol,
                    )) => rewrite(symbol)
                        .map(|fallback| {
                            LinkRelocationTarget::PeAbsoluteAddress(PeImageRelativeTarget::Symbol(
                                fallback,
                            ))
                        })
                        .unwrap_or(relocation.target),
                    _ => relocation.target,
                },
                ..relocation
            };
        }
        contextual
            .try_push(LinkInput {
                symbol: input.symbol,
                symbol_target: input.symbol_target,
                additional_definitions: input.additional_definitions,
                text: input.text,
                readonly_data: input.readonly_data,
                relocations: &arena[..input.relocations.len()],
            })
            .map_err(|_| anyhow!("could not allocate weak-alias link inputs"))?;
        remaining = rest;
    }
    Ok(contextual)
}

fn contextualize_pe_writable_relocations<'data, 'definitions, 'relocations>(
    inputs: &[LinkInput<'data, '_, 'definitions>],
    writable_data: &[PeWritableData<'data, '_>],
    arenas: &'relocations mut [[LinkRelocation<'data>; MAX_LINK_RELOCATIONS]],
) -> Result<Vector<LinkInput<'data, 'relocations, 'definitions>>> {
    if inputs.len() != arenas.len() {
        return Err(anyhow!("contextual relocation arena count mismatch"));
    }
    let link_target_defined = |symbol: &str| {
        inputs.iter().any(|input| {
            (!matches!(
                input.symbol_target,
                LinkDefinitionTarget::CoffTextSection { .. }
                    | LinkDefinitionTarget::CoffSection { .. }
            ) && input.symbol == symbol)
                || input.additional_definitions.iter().any(|definition| {
                    !matches!(
                        definition.target,
                        LinkDefinitionTarget::CoffTextSection { .. }
                            | LinkDefinitionTarget::CoffSection { .. }
                    ) && definition.symbol == symbol
                })
        })
    };
    let writable_target_defined =
        |symbol: &str| writable_data.iter().any(|data| data.symbol == symbol);
    let typed_section_target = |symbol: &str| {
        let mut target = None;
        for definition in inputs.iter().flat_map(|input| {
            core::iter::once(LinkDefinition {
                symbol: input.symbol,
                target: input.symbol_target,
            })
            .chain(input.additional_definitions.iter().copied())
        }) {
            if definition.symbol != symbol {
                continue;
            }
            let candidate = match definition.target {
                LinkDefinitionTarget::CoffTextSection { identity, offset }
                | LinkDefinitionTarget::CoffSection { identity, offset } => (identity, offset),
                _ => continue,
            };
            match target {
                None => target = Some(candidate),
                Some(previous) if previous == candidate => {}
                Some(_) => return (None, true),
            }
        }
        (target, false)
    };
    let import_target = |symbol: &str| {
        inputs.iter().find_map(|input| {
            let defines_import = (input.symbol == symbol
                && input.symbol_target == LinkDefinitionTarget::PeImportAddress)
                || input.additional_definitions.iter().any(|definition| {
                    definition.symbol == symbol
                        && definition.target == LinkDefinitionTarget::PeImportAddress
                });
            defines_import.then(|| {
                input
                    .relocations
                    .iter()
                    .find_map(|relocation| match relocation.target {
                        LinkRelocationTarget::PeImportAddress { library, target }
                        | LinkRelocationTarget::PeImportMetadata {
                            library, target, ..
                        } => Some((library, target)),
                        _ => None,
                    })
            })?
        })
    };
    let mut contextual = Vector::with_capacity(inputs.len())
        .map_err(|_| anyhow!("could not allocate contextual PE link inputs"))?;
    let mut remaining = arenas;
    for input in inputs {
        let (arena, rest) = remaining
            .split_first_mut()
            .ok_or_else(|| anyhow!("contextual relocation arena count mismatch"))?;
        if input.relocations.len() > arena.len() {
            return Err(anyhow!("contextual relocation capacity exceeded"));
        }
        for (index, relocation) in input.relocations.iter().copied().enumerate() {
            arena[index] = match relocation.target {
                LinkRelocationTarget::Symbol(symbol) => {
                    let (typed_target, typed_ambiguous) = typed_section_target(symbol);
                    if typed_ambiguous {
                        relocation
                    } else if !link_target_defined(symbol)
                        && let Some((identity, offset)) = typed_target
                    {
                        LinkRelocation {
                            target: LinkRelocationTarget::CoffSection { identity, offset },
                            ..relocation
                        }
                    } else if let Some((library, target)) = import_target(symbol) {
                        LinkRelocation {
                            target: LinkRelocationTarget::PeImportAddress { library, target },
                            ..relocation
                        }
                    } else if !link_target_defined(symbol) && writable_target_defined(symbol) {
                        LinkRelocation {
                            target: LinkRelocationTarget::PeWritableSymbol(symbol),
                            ..relocation
                        }
                    } else {
                        relocation
                    }
                }
                LinkRelocationTarget::PeImageRelative(PeImageRelativeTarget::Symbol(symbol))
                | LinkRelocationTarget::PeAbsoluteAddress(PeImageRelativeTarget::Symbol(symbol)) => {
                    let absolute_address = matches!(
                        relocation.target,
                        LinkRelocationTarget::PeAbsoluteAddress(_)
                    );
                    let (typed_target, typed_ambiguous) = typed_section_target(symbol);
                    let target = if typed_ambiguous {
                        PeImageRelativeTarget::Symbol(symbol)
                    } else if !link_target_defined(symbol)
                        && let Some((identity, offset)) = typed_target
                    {
                        PeImageRelativeTarget::CoffSection { identity, offset }
                    } else if let Some((library, target)) = import_target(symbol) {
                        PeImageRelativeTarget::ImportAddress { library, target }
                    } else if !link_target_defined(symbol) && writable_target_defined(symbol) {
                        PeImageRelativeTarget::WritableSymbol(symbol)
                    } else {
                        PeImageRelativeTarget::Symbol(symbol)
                    };
                    LinkRelocation {
                        target: if absolute_address {
                            LinkRelocationTarget::PeAbsoluteAddress(target)
                        } else {
                            LinkRelocationTarget::PeImageRelative(target)
                        },
                        ..relocation
                    }
                }
                _ => relocation,
            };
        }
        contextual
            .try_push(LinkInput {
                symbol: input.symbol,
                symbol_target: input.symbol_target,
                additional_definitions: input.additional_definitions,
                text: input.text,
                readonly_data: input.readonly_data,
                relocations: &arena[..input.relocations.len()],
            })
            .map_err(|_| anyhow!("could not allocate contextual PE link inputs"))?;
        remaining = rest;
    }
    Ok(contextual)
}

fn write_linked_pe(
    objects: &[&[u8]],
    archive_group: &[u16],
    archive_member: &[u16],
    import_alias: &[Option<&str>],
    archive_indexed: &[bool],
    entry: &str,
    output: &str,
) -> Result<()> {
    let fragment_count =
        expanded_fragment_count(objects, archive_group, archive_member, ObjectFormat::Coff)?;
    let mut arenas = relocation_arenas(fragment_count)?;
    let mut definitions = definition_arenas(fragment_count)?;
    let decoded = decode_link_inputs(
        objects,
        archive_group,
        archive_member,
        import_alias,
        ObjectFormat::Coff,
        &mut arenas,
        &mut definitions,
    )?;
    let weak_aliases = collect_coff_weak_aliases(objects)?;
    let mut weak_alias_arenas = relocation_arenas(decoded.inputs.len())?;
    let weak_alias_inputs =
        contextualize_coff_weak_aliases(&decoded.inputs, &weak_aliases, &mut weak_alias_arenas)?;
    let mut selected = selected_link_inputs(
        &weak_alias_inputs,
        &decoded.archive_group,
        &decoded.archive_member,
        &decoded.source_object,
        &decoded.comdat_selection,
        entry,
    )?;
    loop {
        let readonly_absolute_relocations = selected_readonly_absolute_relocations(
            objects,
            archive_group,
            archive_member,
            &selected,
        )?;
        if !retain_exact_readonly_relocation_targets(
            &weak_alias_inputs,
            &decoded.archive_group,
            &decoded.archive_member,
            &decoded.source_object,
            &decoded.comdat_selection,
            &mut selected,
            &readonly_absolute_relocations,
        )? {
            break;
        }
    }
    let writable_count = writable_fragment_count(objects)?;
    let mut probe_writable_arenas = writable_relocation_arenas(writable_count)?;
    let writable_frontier_start = selected.inputs.len();
    loop {
        let probe_writable_data = selected_writable_data(
            objects,
            archive_group,
            archive_member,
            archive_indexed,
            &selected,
            &mut probe_writable_arenas,
        )?;
        let changed = retain_writable_relocation_targets(
            &weak_alias_inputs,
            &decoded.archive_group,
            &decoded.archive_member,
            &decoded.source_object,
            &decoded.comdat_selection,
            &mut selected,
            &probe_writable_data,
        )?;
        drop(probe_writable_data);
        if !changed {
            break;
        }
    }
    let named_frontier_start = selected.inputs.len();
    retain_named_code_targets(
        &weak_alias_inputs,
        &decoded.archive_group,
        &decoded.archive_member,
        &decoded.source_object,
        &decoded.comdat_selection,
        &mut selected,
        writable_frontier_start,
    )?;
    retain_named_code_targets(
        &weak_alias_inputs,
        &decoded.archive_group,
        &decoded.archive_member,
        &decoded.source_object,
        &decoded.comdat_selection,
        &mut selected,
        named_frontier_start,
    )?;
    loop {
        let readonly_absolute_relocations = selected_readonly_absolute_relocations(
            objects,
            archive_group,
            archive_member,
            &selected,
        )?;
        if !retain_exact_readonly_relocation_targets(
            &weak_alias_inputs,
            &decoded.archive_group,
            &decoded.archive_member,
            &decoded.source_object,
            &decoded.comdat_selection,
            &mut selected,
            &readonly_absolute_relocations,
        )? {
            break;
        }
    }
    order_selected_pe_profile_name_inputs(&mut selected);
    let readonly_absolute_relocations =
        selected_readonly_absolute_relocations(objects, archive_group, archive_member, &selected)?;
    let mut runtime_arena = [PeRuntimeFunction {
        begin_symbol: "unused",
        begin_identity: None,
        begin_offset: 0,
        end_symbol: "unused",
        end_identity: None,
        end_offset: 0,
        unwind_info: &[],
    }; MAX_PE_RUNTIME_FUNCTIONS];
    let runtime_functions = selected_runtime_functions(
        objects,
        archive_group,
        archive_member,
        &selected,
        &mut runtime_arena,
    )?;
    let mut writable_arenas = writable_relocation_arenas(writable_count)?;
    let writable_data = selected_writable_data(
        objects,
        archive_group,
        archive_member,
        archive_indexed,
        &selected,
        &mut writable_arenas,
    )?;
    let mut contextual_arenas = relocation_arenas(selected.inputs.len())?;
    let contextual_inputs = contextualize_pe_writable_relocations(
        &selected.inputs,
        &writable_data,
        &mut contextual_arenas,
    )?;
    let payload = selected_payload_bound(&contextual_inputs, &runtime_functions, &writable_data)?;
    match pe_capacity_tier(payload) {
        PeCapacityTier::Tiny => write_pe_image::<{ 32 * 1024 }, { 16 * 1024 }>(
            &contextual_inputs,
            &runtime_functions,
            &writable_data,
            &readonly_absolute_relocations,
            entry,
            output,
        ),
        PeCapacityTier::Small => write_pe_image::<{ 512 * 1024 }, { 256 * 1024 }>(
            &contextual_inputs,
            &runtime_functions,
            &writable_data,
            &readonly_absolute_relocations,
            entry,
            output,
        ),
        PeCapacityTier::Medium => write_pe_image::<{ 1024 * 1024 }, { 512 * 1024 }>(
            &contextual_inputs,
            &runtime_functions,
            &writable_data,
            &readonly_absolute_relocations,
            entry,
            output,
        ),
        PeCapacityTier::Large => write_pe_image::<{ 768 * 1024 }, { 768 * 1024 }>(
            &contextual_inputs,
            &runtime_functions,
            &writable_data,
            &readonly_absolute_relocations,
            entry,
            output,
        ),
        PeCapacityTier::Maximum => write_pe_image::<MAX_EXECUTABLE_BYTES, MAX_PE_LINKED_BYTES>(
            &contextual_inputs,
            &runtime_functions,
            &writable_data,
            &readonly_absolute_relocations,
            entry,
            output,
        ),
    }
}

fn pe_capacity_tier(payload: usize) -> PeCapacityTier {
    if payload <= 16 * 1024 {
        PeCapacityTier::Tiny
    } else if payload <= 256 * 1024 {
        PeCapacityTier::Small
    } else if payload <= 512 * 1024 {
        PeCapacityTier::Medium
    } else if payload <= 768 * 1024 {
        PeCapacityTier::Large
    } else {
        PeCapacityTier::Maximum
    }
}

fn global_link_definitions<'input, 'data, 'relocations, 'definitions>(
    input: &'input LinkInput<'data, 'relocations, 'definitions>,
) -> impl Iterator<Item = LinkDefinition<'data>> + 'input
where
    'data: 'input,
    'definitions: 'input,
{
    core::iter::once(LinkDefinition {
        symbol: input.symbol,
        target: input.symbol_target,
    })
    .chain(input.additional_definitions.iter().copied())
    .filter(|definition| {
        !matches!(
            definition.target,
            LinkDefinitionTarget::CoffTextSection { .. } | LinkDefinitionTarget::CoffSection { .. }
        )
    })
}

fn duplicate_global_link_symbol<'data>(inputs: &[LinkInput<'data, '_, '_>]) -> Option<&'data str> {
    for (input_index, input) in inputs.iter().enumerate() {
        for (definition_index, definition) in global_link_definitions(input).enumerate() {
            let defined_earlier = inputs[..input_index].iter().any(|earlier| {
                global_link_definitions(earlier)
                    .any(|candidate| candidate.symbol == definition.symbol)
            }) || global_link_definitions(input)
                .take(definition_index)
                .any(|candidate| candidate.symbol == definition.symbol);
            if defined_earlier {
                return Some(definition.symbol);
            }
        }
    }
    None
}

fn write_pe_image<const MAX_IMAGE: usize, const MAX_LINKED: usize>(
    inputs: &[LinkInput<'_, '_, '_>],
    runtime_functions: &[PeRuntimeFunction<'_>],
    writable_data: &[PeWritableData<'_, '_>],
    readonly_absolute_relocations: &[PeReadonlyAbsoluteRelocation<'_>],
    entry: &str,
    output: &str,
) -> Result<()> {
    let link_target_defined = |symbol: &str| {
        inputs.iter().any(|input| {
            (!matches!(
                input.symbol_target,
                LinkDefinitionTarget::CoffTextSection { .. }
                    | LinkDefinitionTarget::CoffSection { .. }
            ) && input.symbol == symbol)
                || input.additional_definitions.iter().any(|definition| {
                    !matches!(
                        definition.target,
                        LinkDefinitionTarget::CoffTextSection { .. }
                            | LinkDefinitionTarget::CoffSection { .. }
                    ) && definition.symbol == symbol
                })
        })
    };
    let writable_target_defined =
        |symbol: &str| writable_data.iter().any(|data| data.symbol == symbol);
    let writable_section_defined = |identity: CoffSectionIdentity| {
        writable_data
            .iter()
            .any(|data| data.identity == Some(identity))
    };
    let tls_section_defined = |identity: CoffSectionIdentity| {
        writable_data
            .iter()
            .any(|data| matches!(data.kind, PeDataKind::Tls(_)) && data.identity == Some(identity))
    };
    let named_target_defined =
        |symbol: &str| link_target_defined(symbol) || writable_target_defined(symbol);
    let section_identity_defined = |identity: CoffSectionIdentity| {
        inputs.iter().any(|input| {
            matches!(input.symbol_target, LinkDefinitionTarget::CoffTextSection { identity: candidate, .. } | LinkDefinitionTarget::CoffSection { identity: candidate, .. } if candidate == identity)
                || input.additional_definitions.iter().any(|definition| {
                    matches!(definition.target, LinkDefinitionTarget::CoffTextSection { identity: candidate, .. } | LinkDefinitionTarget::CoffSection { identity: candidate, .. } if candidate == identity)
                })
        })
    };
    for relocation in readonly_absolute_relocations {
        if let Some(identity) = relocation.readonly_identity
            && !section_identity_defined(identity)
        {
            return Err(anyhow!(
                "selected read-only relocation owner section is undefined: object {}, section {}",
                identity.object(),
                identity.section()
            ));
        }
        if relocation.readonly_identity.is_none()
            && !named_target_defined(relocation.readonly_owner)
        {
            return Err(anyhow!(
                "selected read-only relocation owner is undefined: {}",
                relocation.readonly_owner
            ));
        }
        if relocation.target_identity.is_none() && !named_target_defined(relocation.target_symbol) {
            return Err(anyhow!(
                "selected read-only relocation target is undefined: {}",
                relocation.target_symbol
            ));
        }
        if let Some(identity) = relocation.target_identity
            && !section_identity_defined(identity)
            && !writable_section_defined(identity)
        {
            return Err(anyhow!(
                "selected read-only relocation target section is undefined: {} (object {}, section {})",
                relocation.target_symbol,
                identity.object(),
                identity.section()
            ));
        }
    }
    for input in inputs {
        for relocation in input.relocations {
            if let LinkRelocationTarget::Symbol(symbol)
            | LinkRelocationTarget::GotPcRelativeSymbol(symbol)
            | LinkRelocationTarget::RequiredSymbol(symbol)
            | LinkRelocationTarget::LocalSymbol(symbol) = relocation.target
                && !link_target_defined(symbol)
            {
                let kind = match relocation.target {
                    LinkRelocationTarget::Symbol(_) => "symbol",
                    LinkRelocationTarget::GotPcRelativeSymbol(_) => "GOT-relative symbol",
                    LinkRelocationTarget::RequiredSymbol(_) => "required symbol",
                    LinkRelocationTarget::LocalSymbol(_) => "local symbol",
                    _ => unreachable!(),
                };
                return Err(anyhow!(
                    "selected code relocation {} target is undefined: {}",
                    kind,
                    symbol,
                ));
            }
            if let LinkRelocationTarget::PeWritableSymbol(symbol) = relocation.target
                && !writable_target_defined(symbol)
            {
                return Err(anyhow!(
                    "selected code relocation writable target is undefined: {}",
                    symbol
                ));
            }
            if let LinkRelocationTarget::PeWritableSection { identity, .. } = relocation.target
                && !writable_section_defined(identity)
            {
                return Err(anyhow!(
                    "selected code relocation writable section is undefined: object {}, section {}",
                    identity.object(),
                    identity.section()
                ));
            }
            if let LinkRelocationTarget::PeTlsSection { identity, .. } = relocation.target
                && !tls_section_defined(identity)
            {
                return Err(anyhow!(
                    "selected PE TLS target section is undefined: object {}, section {}",
                    identity.object(),
                    identity.section()
                ));
            }
            if let LinkRelocationTarget::CoffSection { identity, .. } = relocation.target
                && !section_identity_defined(identity)
            {
                return Err(anyhow!(
                    "selected code relocation target section is undefined: object {}, section {}",
                    identity.object(),
                    identity.section()
                ));
            }
        }
    }
    for function in runtime_functions {
        for (identity, symbol) in [
            (function.begin_identity, function.begin_symbol),
            (function.end_identity, function.end_symbol),
        ] {
            match identity {
                Some(identity) if !section_identity_defined(identity) => {
                    return Err(anyhow!(
                        "selected runtime-function target section is undefined: object {}, section {}",
                        identity.object(),
                        identity.section()
                    ));
                }
                None if !named_target_defined(symbol) => {
                    return Err(anyhow!(
                        "selected runtime-function target is undefined: {}",
                        symbol
                    ));
                }
                _ => {}
            }
        }
    }
    for data in writable_data {
        for relocation in data.relocations {
            match relocation.target {
                PeWritableRelocationTarget::Readonly { owner, .. }
                    if !named_target_defined(owner) =>
                {
                    return Err(anyhow!(
                        "selected writable relocation read-only owner is undefined: {}",
                        owner
                    ));
                }
                PeWritableRelocationTarget::TextSymbol(symbol) if !named_target_defined(symbol) => {
                    return Err(anyhow!(
                        "selected writable relocation text target is undefined: {}",
                        symbol
                    ));
                }
                PeWritableRelocationTarget::TlsSection { identity, .. }
                    if !tls_section_defined(identity) =>
                {
                    return Err(anyhow!(
                        "selected writable PE TLS target section is undefined: object {}, section {}",
                        identity.object(),
                        identity.section()
                    ));
                }
                PeWritableRelocationTarget::WritableSection { identity, .. }
                | PeWritableRelocationTarget::Relative32WritableSection { identity, .. }
                    if !writable_section_defined(identity) =>
                {
                    return Err(anyhow!(
                        "selected writable relocation writable section is undefined: object {}, section {}",
                        identity.object(),
                        identity.section()
                    ));
                }
                PeWritableRelocationTarget::WritableSymbol(symbol)
                    if !named_target_defined(symbol) =>
                {
                    return Err(anyhow!(
                        "selected writable relocation target is undefined: {}",
                        symbol
                    ));
                }
                PeWritableRelocationTarget::CoffSection { identity, .. }
                    if !section_identity_defined(identity) =>
                {
                    return Err(anyhow!(
                        "selected writable relocation target section is undefined: object {}, section {}",
                        identity.object(),
                        identity.section()
                    ));
                }
                _ => {}
            }
        }
    }
    if let Some(symbol) = duplicate_global_link_symbol(inputs) {
        return Err(anyhow!(
            "selected link symbol is defined more than once: {}",
            symbol
        ));
    }
    let mut linked_scratch = Vector::with_capacity(MAX_LINKED)
        .map_err(|_| anyhow!("could not allocate bounded PE linked-image scratch"))?;
    linked_scratch
        .try_resize(MAX_LINKED, 0)
        .map_err(|_| anyhow!("could not initialize bounded PE linked-image scratch"))?;
    let mut executable = Vector::with_capacity(MAX_IMAGE)
        .map_err(|_| anyhow!("could not allocate bounded PE image output"))?;
    executable
        .try_resize(MAX_IMAGE, 0)
        .map_err(|_| anyhow!("could not initialize bounded PE image output"))?;
    let code_relocation_count = inputs.iter().try_fold(0usize, |count, input| {
        count
            .checked_add(input.relocations.len())
            .ok_or_else(|| anyhow!("selected code relocation count overflow"))
    })?;
    let length =
        link_x86_64_pe_with_data_unwind_and_readonly_relocations_into_with_linked_scratch(
            inputs,
            entry,
            runtime_functions,
            writable_data,
            readonly_absolute_relocations,
            &mut executable,
            &mut linked_scratch,
        )
        .map_err(|error| {
            anyhow!(
                "could not serialize linked PE image: {} (code relocations {}, runtime functions {}, read-only relocations {})",
                error,
                code_relocation_count,
                runtime_functions.len(),
                readonly_absolute_relocations.len()
            )
        })?;
    mrml_runtime::write_file(output, &executable[..length])?;
    println!("linked {} to {} deterministic PE bytes", entry, length);
    Ok(())
}

fn write_linked_elf(
    objects: &[&[u8]],
    _archive_group: &[u16],
    _archive_member: &[u16],
    entry: &str,
    output: &str,
) -> Result<()> {
    let link_selection = select_x86_64_elf_link_sections_detailed(objects, entry)
        .map_err(|error| anyhow!("could not select reachable ELF sections: {}", error))?;
    let mut sections: Vector<ElfSelectedSections<'_>> = Vector::with_capacity(objects.len())
        .map_err(|_| anyhow!("could not allocate selected ELF section views"))?;
    let mut definitions: Vector<ElfSelectedDefinitions<'_>> = Vector::with_capacity(objects.len())
        .map_err(|_| anyhow!("could not allocate selected ELF definition views"))?;
    let mut relocations: Vector<ElfSelectedRelocations<'_>> = Vector::with_capacity(objects.len())
        .map_err(|_| anyhow!("could not allocate selected ELF relocation views"))?;
    for (object, selection) in objects.iter().zip(link_selection.selections()) {
        sections
            .try_push(
                decode_x86_64_elf_selected_sections(object, selection).map_err(|error| {
                    anyhow!("could not decode reachable ELF sections: {}", error)
                })?,
            )
            .map_err(|_| anyhow!("could not allocate selected ELF section views"))?;
        definitions
            .try_push(
                decode_x86_64_elf_selected_definitions_from_sections(
                    object,
                    selection,
                    sections
                        .last()
                        .ok_or_else(|| anyhow!("selected ELF section view is missing"))?,
                )
                .map_err(|error| {
                    anyhow!("could not decode reachable ELF definitions: {}", error)
                })?,
            )
            .map_err(|_| anyhow!("could not allocate selected ELF definition views"))?;
        relocations
            .try_push(
                decode_x86_64_elf_selected_relocations_from_sections(
                    object,
                    selection,
                    sections
                        .last()
                        .ok_or_else(|| anyhow!("selected ELF section view is missing"))?,
                )
                .map_err(|error| {
                    anyhow!("could not decode reachable ELF relocations: {}", error)
                })?,
            )
            .map_err(|_| anyhow!("could not allocate selected ELF relocation views"))?;
    }
    let mut selected = Vector::with_capacity(objects.len())
        .map_err(|_| anyhow!("could not allocate selected ELF object views"))?;
    for index in 0..objects.len() {
        selected
            .try_push(ElfSelectedObject {
                sections: &sections[index],
                definitions: &definitions[index],
                relocations: &relocations[index],
            })
            .map_err(|_| anyhow!("could not allocate selected ELF object views"))?;
    }
    let mut payload = 4096usize;
    for view in &sections {
        for section in view.sections() {
            payload = payload
                .checked_add(section.size)
                .and_then(|bytes| bytes.checked_add(4096))
                .ok_or_else(|| anyhow!("selected ELF payload size overflow"))?;
        }
    }
    if payload <= 16 * 1024 {
        return write_selected_elf_image::<{ 32 * 1024 }, { 16 * 1024 }>(&selected, entry, output);
    }
    if payload <= 256 * 1024 {
        return write_selected_elf_image::<{ 512 * 1024 }, { 256 * 1024 }>(
            &selected, entry, output,
        );
    }
    write_selected_elf_image::<MAX_EXECUTABLE_BYTES, MAX_ELF_PAYLOAD_BYTES>(
        &selected, entry, output,
    )
}

fn write_selected_elf_image<const MAX_IMAGE: usize, const MAX_PAYLOAD: usize>(
    inputs: &[ElfSelectedObject<'_, '_>],
    entry: &str,
    output: &str,
) -> Result<()> {
    let executable =
        link_x86_64_elf_selected_process_executable::<MAX_IMAGE, MAX_PAYLOAD>(inputs, entry)
            .map_err(mrml_error::message)?;
    mrml_runtime::write_file(output, executable.bytes())?;
    println!(
        "linked {} to {} deterministic selected-section ELF64 bytes",
        entry,
        executable.bytes().len()
    );
    Ok(())
}

fn selected_payload_bound(
    inputs: &[LinkInput<'_, '_, '_>],
    runtime_functions: &[PeRuntimeFunction<'_>],
    writable_data: &[PeWritableData<'_, '_>],
) -> Result<usize> {
    let mut bytes = 4096usize;
    for input in inputs {
        bytes = bytes
            .checked_add(input.text.len())
            .and_then(|bytes| bytes.checked_add(input.readonly_data.len()))
            .and_then(|bytes| bytes.checked_add(32))
            .ok_or_else(|| anyhow!("selected link payload size overflow"))?;
    }
    for function in runtime_functions {
        bytes = bytes
            .checked_add(function.unwind_info.len())
            .and_then(|bytes| bytes.checked_add(16))
            .ok_or_else(|| anyhow!("selected unwind payload size overflow"))?;
    }
    for data in writable_data {
        bytes = bytes
            .checked_add(data.initialized.len())
            .and_then(|bytes| bytes.checked_add(data.zeroed_size))
            .and_then(|bytes| bytes.checked_add(16))
            .ok_or_else(|| anyhow!("selected writable payload size overflow"))?;
    }
    Ok(bytes)
}

fn parse_emit_kind(value: &str) -> Result<EmitKind> {
    match value {
        "elf64" => Ok(EmitKind::Object(ObjectFormat::Elf64)),
        "coff" => Ok(EmitKind::Object(ObjectFormat::Coff)),
        "pe" => Ok(EmitKind::Pe),
        "elf-executable" => Ok(EmitKind::ElfExecutable),
        _ => Err(anyhow!(
            "emit kind must be elf64, coff, pe, or elf-executable"
        )),
    }
}

fn parse_codegen_options(value: &str) -> Result<CodegenOptions> {
    match value {
        "overflow-checks=yes" | "overflow-checks=on" => Ok(CodegenOptions::CHECKED),
        "overflow-checks=no" | "overflow-checks=off" => Ok(CodegenOptions::WRAPPING),
        _ => Err(anyhow!("overflow-checks must be yes or no")),
    }
}

mrml_runtime::mrml_entrypoint!(application_main);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_source_check_reads_only_the_three_explicit_paths_with_one_budget() {
        let arguments = [
            "--edge", "0:system_generation=2", "--edge", "0:component_resolution=1",
            "--target-os", "windows", "--features", "--", "root", "caller", "provider",
        ].map(Text::from);
        let inputs = [
            ("root", "mod component_resolution;\nmod system_generation;\n"),
            ("caller", "fn package_identifier(value: &str) -> bool { crate::system_generation::package_identifier(value) }"),
            ("provider", "pub(crate) fn package_identifier(value: &str) -> bool { value.is_empty() }"),
        ];
        let mut remaining = HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES;
        let mut reads = 0;
        let result = check_hosted_source_set(&arguments, |path, limit| {
            let (expected_path, source) = inputs[reads];
            assert_eq!(path, expected_path);
            assert_eq!(limit, remaining);
            reads += 1;
            remaining -= source.len();
            Ok(Text::from(source))
        });
        assert_eq!(reads, 3);
        assert_eq!(result.unwrap(), (2, 0));
    }

    #[test]
    fn hosted_source_check_refuses_invalid_edge_or_file_count_before_reading() {
        let mut arguments = [
            "--edge", "0:component_resolution=1", "--edge", "0:system_generation=1",
            "--target-os", "windows", "--features", "--", "root", "caller", "provider",
        ].map(Text::from);
        let result = check_hosted_source_set(&arguments, |_, _| panic!("invalid edges must refuse before reading"));
        assert_eq!(
            result.unwrap_err().as_str(),
            "source check requires unique root edges to distinct component_resolution and system_generation units",
        );

        arguments[3] = Text::from("0:system_generation=2");
        let result = check_hosted_source_set(&arguments[..10], |_, _| panic!("wrong file count must refuse before reading"));
        assert_eq!(result.unwrap_err().as_str(), "source check requires exactly three input paths after --");
    }

    #[test]
    fn hosted_source_check_refuses_bad_caller_selectors_before_reading() {
        let mut arguments = [
            "--caller", "gateway::route::extra", "--edge", "0:gateway=2",
            "--edge", "0:readings=1", "--target-os", "windows", "--features",
            "--", "root", "readings", "gateway",
        ].map(Text::from);
        for selector in ["gateway::route::extra", "other::route"] {
            arguments[1] = Text::from(selector);
            let result = check_hosted_source_set(&arguments, |_, _| {
                panic!("invalid caller selector must refuse before reading")
            });
            assert_eq!(
                result.unwrap_err().as_str(),
                "source check caller must be MODULE::FUNCTION for a supplied child",
            );
        }
    }

    #[test]
    fn hosted_three_sibling_metadata_refuses_before_opening_files() {
        let original = [
            "--caller", "gateway::route", "--edge", "0:reserve=1", "--edge", "0:gateway=2",
            "--edge", "0:readings=3", "--target-os", "windows", "--features", "--",
            "missing-root", "missing-reserve", "missing-gateway", "missing-readings",
        ];
        let invalid_edges = "source check requires one root edge per declared module to distinct children";
        for (index, value, expected) in [
            (1, "unmatched::route", "source check caller must be MODULE::FUNCTION for a supplied child"),
            (7, "0:reading=4", invalid_edges),
            (7, "0:reserve=3", invalid_edges),
            (7, "0:readings=1", invalid_edges),
            (7, "1:readings=3", invalid_edges),
            (7, "not-an-edge", "expected --edge PARENT:NAME=CHILD"),
        ] {
            let mut arguments = original.map(Text::from);
            arguments[index] = Text::from(value);
            let result = check_hosted_source_set(&arguments, |_, _| {
                panic!("invalid three-edge metadata must refuse before reading")
            });
            assert_eq!(result.unwrap_err().as_str(), expected);
        }

        let arguments = original.map(Text::from);
        let result = check_hosted_source_set(&arguments[..15], |_, _| {
            panic!("wrong four-input count must refuse before reading")
        });
        assert_eq!(result.unwrap_err().as_str(), "source check requires exactly four input paths for three edges");
    }

    const CONSUMER_CHECK_ARGS: [&str; 16] = [
        "--consumer", "consumer",
        "--edge", "0:catalog=1", "--edge", "0:online=2", "--edge", "0:consumer=3",
        "--target-os", "windows", "--features", "--", "root", "catalog", "online", "consumer",
    ];
    const CONSUMER_CHECK_ROOT: &str = concat!(
        "mod catalog; mod online; mod consumer; ",
        "pub use catalog::*; pub use online::{PREFIX, StatementError, Statement};",
    );
    const CONSUMER_CHECK_CATALOG: &str = "pub enum InterfaceCatalogError { Format }";
    const CONSUMER_CHECK_ONLINE: &str = concat!(
        "pub const PREFIX: usize = 7; pub enum StatementError { Format } ",
        "pub struct Statement { tag: u8 }",
    );

    #[test]
    fn consumer_check_formats_complete_bindings_in_source_order() {
        let arguments = CONSUMER_CHECK_ARGS.map(Text::from);
        let inputs = [
            ("root", CONSUMER_CHECK_ROOT),
            ("catalog", CONSUMER_CHECK_CATALOG),
            ("online", CONSUMER_CHECK_ONLINE),
            ("consumer", "use crate::{Statement, InterfaceCatalogError, PREFIX, StatementError}; fn check() -> bool { true }"),
        ];
        let mut remaining = HOSTED_PACKAGE_CHECK_MAX_SOURCE_BYTES;
        let mut reads = 0;
        let output = check_hosted_consumer_source_set(&arguments, |path, limit| {
            let (expected_path, source) = inputs[reads];
            assert_eq!((path, limit), (expected_path, remaining));
            reads += 1;
            remaining -= source.len();
            Ok(Text::from(source))
        }).unwrap();
        assert_eq!(reads, 4);
        assert_eq!(output.as_str(), concat!(
            "checked import Statement type unit 2 item 2\n",
            "checked import InterfaceCatalogError type unit 1 item 0\n",
            "checked import PREFIX value unit 2 item 0\n",
            "checked import StatementError type unit 2 item 1\n",
        ));
    }

    #[test]
    fn consumer_check_refuses_late_members_without_binding_output() {
        let arguments = CONSUMER_CHECK_ARGS.map(Text::from);
        for (catalog, consumer, name, reason) in [
            (CONSUMER_CHECK_CATALOG, "use crate::{InterfaceCatalogError, Absent};", "Absent", "missing"),
            ("pub enum InterfaceCatalogError { Format } pub const StatementError: usize = 8;",
             "use crate::{InterfaceCatalogError, StatementError};", "StatementError", "ambiguous"),
            (CONSUMER_CHECK_CATALOG,
             "use crate::{InterfaceCatalogError, PREFIX}; const PREFIX: usize = 1;",
             "PREFIX", "shadowed"),
        ] {
            let result = check_hosted_consumer_source_set(&arguments, |path, _| {
                Ok(Text::from(match path {
                    "root" => CONSUMER_CHECK_ROOT,
                    "catalog" => catalog,
                    "online" => CONSUMER_CHECK_ONLINE,
                    "consumer" => consumer,
                    _ => panic!("unexpected source check path"),
                }))
            });
            let start = consumer.find(name).unwrap();
            let expected = std::format!("source import member {reason} at {start}..{}", start + name.len());
            assert_eq!(result.unwrap_err().as_str(), expected.as_str());
        }
    }

    #[test]
    fn consumer_check_refuses_invalid_metadata_before_reading() {
        for (index, replacement, expected) in [
            (1, "other::item", "source import check consumer must name a supplied child"),
            (1, "unmatched", "source import check consumer must name a supplied child"),
            (7, "0:consumer=2", "source import check requires one root edge per declared module to distinct children"),
            (7, "0:online=3", "source import check requires one root edge per declared module to distinct children"),
            (7, "1:consumer=3", "source import check requires one root edge per declared module to distinct children"),
            (7, "0:consumer=4", "source import check requires one root edge per declared module to distinct children"),
            (7, "malformed", "expected --edge PARENT:NAME=CHILD"),
            (9, "other-os", "source inspection target OS must be linux or windows"),
        ] {
            let mut arguments = CONSUMER_CHECK_ARGS.map(Text::from);
            arguments[index] = Text::from(replacement);
            let error = check_hosted_consumer_source_set(&arguments, |_, _| {
                panic!("invalid consumer metadata must refuse before reading")
            }).unwrap_err();
            assert_eq!(error.as_str(), expected);
        }
        let arguments = CONSUMER_CHECK_ARGS.map(Text::from);
        let error = check_hosted_consumer_source_set(&arguments[..arguments.len() - 1], |_, _| {
            panic!("invalid input count must refuse before reading")
        }).unwrap_err();
        assert_eq!(error.as_str(), "source import check requires exactly four input paths for three edges");

        let consumer_first = ["--consumer", "consumer", "--caller", "consumer::check"].map(Text::from);
        let caller_first = ["--caller", "consumer::check", "--consumer", "consumer"].map(Text::from);
        assert_eq!(check_hosted_consumer_source_set(&consumer_first, |_, _| {
            panic!("conflicting selectors must refuse before reading")
        }).unwrap_err().as_str(), SOURCE_SET_CONSUMER_USAGE);
        assert_eq!(check_hosted_source_set(&caller_first, |_, _| {
            panic!("conflicting selectors must refuse before reading")
        }).unwrap_err().as_str(), SOURCE_SET_CHECK_USAGE);
    }

    fn run_with_linker_stack(test: fn()) {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(test)
            .unwrap()
            .join()
            .unwrap();
    }

    fn append_archive_member(archive: &mut Vector<u8>, name: &str, bytes: &[u8]) {
        let mut header = [b' '; 60];
        let name = name.as_bytes();
        header[..name.len()].copy_from_slice(name);
        let mut size = bytes.len();
        let mut digits = [0u8; 10];
        let mut count = 0usize;
        loop {
            digits[count] = b'0' + u8::try_from(size % 10).unwrap();
            count += 1;
            size /= 10;
            if size == 0 {
                break;
            }
        }
        for index in 0..count {
            header[48 + index] = digits[count - index - 1];
        }
        header[58..60].copy_from_slice(b"`\n");
        for byte in header.into_iter().chain(bytes.iter().copied()) {
            archive.try_push(byte).unwrap();
        }
        if bytes.len() % 2 != 0 {
            archive.try_push(b'\n').unwrap();
        }
    }

    fn short_import_object() -> std::vec::Vec<u8> {
        let payload = b"WaitOnAddress\0api-ms-win-core-synch-l1-2-0.dll\0";
        let mut object = std::vec![0u8; 20 + payload.len()];
        object[..4].copy_from_slice(b"\0\0\xff\xff");
        object[6..8].copy_from_slice(&0x8664u16.to_le_bytes());
        object[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        object[18..20].copy_from_slice(&4u16.to_le_bytes());
        object[20..].copy_from_slice(payload);
        object
    }

    #[test]
    fn source_inspection_rejects_whole_function_type_placeholders() {
        let inspect = |source: &str, features: &[&str]| {
            inspect_source_item_count::<2, 2>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(features).unwrap(),
                },
                source,
            )
        };
        let valid = "type Output = u8; fn explicit(_: u8) -> (Output, u8) { (1, 2) }";
        assert_eq!(inspect(valid, &[]).unwrap(), 2);
        let inactive = "#[cfg(any())] fn skipped(_: _) -> _ { 1 } fn visible() {}";
        assert_eq!(inspect(inactive, &[]).unwrap(), 1);
        let gated = "fn gated(#[cfg(feature = \"infer\")] value: _) {}";
        assert_eq!(inspect(gated, &[]).unwrap(), 1);
        assert!(
            inspect(gated, &["infer"])
                .unwrap_err()
                .as_str()
                .contains("write an explicit type instead of `_` in a function signature")
        );

        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ ";
        for (signature, expected) in [
            (
                "fn bare(value: _) {}",
                "example.rs:2:24: write an explicit type instead of `_` in a function signature at bytes 34..35",
            ),
            (
                "fn infer() -> _ { 1 }",
                "example.rs:2:23: write an explicit type instead of `_` in a function signature at bytes 33..34",
            ),
            (
                "fn grouped() -> (( /* annotation */ _ )) { 1 }",
                "example.rs:2:45: write an explicit type instead of `_` in a function signature at bytes 55..56",
            ),
        ] {
            let source = std::format!("{prefix}{signature}");
            assert_eq!(inspect(&source, &[]).unwrap_err().as_str(), expected);
        }
    }

    #[test]
    fn source_inspection_rejects_nested_function_type_placeholders() {
        let inspect = |source: &str| {
            inspect_source_item_count::<4, 2>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        let valid = "type Output = u8; \
            fn explicit(value: (Output, u8), array: [u8; 2]) {}";
        assert_eq!(inspect(valid).unwrap(), 2);
        let const_wildcard = "fn explicit(value: [u8; const { let _ = 1; 2 }]) {}";
        assert_eq!(inspect(const_wildcard).unwrap(), 1);

        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ ";
        for (signature, expected) in [
            (
                "fn parameter(value: Option<_>) {}",
                "example.rs:2:36: write an explicit type instead of `_` in a function signature at bytes 46..47",
            ),
            (
                "fn tuple(value: (u8, _)) {}",
                "example.rs:2:30: write an explicit type instead of `_` in a function signature at bytes 40..41",
            ),
            (
                "fn array(value: [_; 2]) {}",
                "example.rs:2:26: write an explicit type instead of `_` in a function signature at bytes 36..37",
            ),
            (
                "fn result() -> Option<_> { 1 }",
                "example.rs:2:31: write an explicit type instead of `_` in a function signature at bytes 41..42",
            ),
        ] {
            let source = std::format!("{prefix}{signature}");
            assert_eq!(inspect(&source).unwrap_err().as_str(), expected);
        }
    }

    #[test]
    fn source_inspection_rejects_method_type_placeholders() {
        let inspect = |source: &str| {
            inspect_source_item_count::<4, 4>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        let valid = "trait Inspect { \
            fn check(&self, value: Option<u8>, bytes: [u8; const { let _ = 1; 2 }]) -> u8; \
        }";
        assert_eq!(inspect(valid).unwrap(), 1);

        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ ";
        for (declaration, expected) in [
            (
                "trait Inspect { fn check(&self, value: Option<_>); }",
                "example.rs:2:55: write an explicit type instead of `_` in a function signature at bytes 65..66",
            ),
            (
                "trait Inspect { fn check(&self) -> Option<_>; }",
                "example.rs:2:51: write an explicit type instead of `_` in a function signature at bytes 61..62",
            ),
            (
                "trait Inspect { fn check(&self, value: u8); } struct Host; \
                    impl Inspect for Host { fn check(&self, value: Option<_>) {} }",
                "example.rs:2:122: write an explicit type instead of `_` in a function signature at bytes 132..133",
            ),
        ] {
            let source = std::format!("{prefix}{declaration}");
            assert_eq!(inspect(&source).unwrap_err().as_str(), expected);
        }
    }

    #[test]
    fn source_inspection_rejects_duplicate_method_parameter_bindings() {
        let inspect = |source: &str| {
            inspect_source_item_count::<4, 4>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        let valid = "trait Inspect { \
            fn check(&self, _: u8, _: u8, left: u8, right: u8); \
        }";
        assert_eq!(inspect(valid).unwrap(), 1);

        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ ";
        let source = std::format!(
            "{prefix}trait Inspect {{ fn check(&self, value: u8, r#value: u8); }}"
        );
        assert_eq!(
            inspect(&source).unwrap_err().as_str(),
            "example.rs:2:52: this parameter name is already bound in the method at bytes 62..69",
        );
    }

    #[test]
    fn source_inspection_checks_direct_scalar_parameter_returns() {
        let inspect = |source: &str, enabled: &[&str]| {
            inspect_source_item_count::<4, 2>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(enabled).unwrap(),
                },
                source,
            )
        };
        let forward = "fn read(value: Input) -> Output { r#value } \
            type Input = Later; type Output = u8; type Later = u8;";
        assert_eq!(inspect(forward, &[]).unwrap(), 4);
        let cast = "fn read(value: u8) -> i8 { value as i8 }";
        assert_eq!(inspect(cast, &[]).unwrap(), 1);

        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ ";
        let mismatch = std::format!("{prefix}fn read(value: Flag) -> Word {{ r#value }} \
            type Flag = bool; type Word = u8;");
        assert_eq!(
            inspect(&mismatch, &[]).unwrap_err().as_str(),
            "example.rs:2:40: returned parameter type does not match the declared return type at bytes 50..57",
        );
        let gated = "#[cfg(feature = \"check\")] fn gated(value: bool) -> u8 { value }";
        assert_eq!(inspect(gated, &[]).unwrap(), 0);
        assert!(
            inspect(gated, &["check"])
                .unwrap_err()
                .as_str()
                .contains("returned parameter type does not match the declared return type")
        );
    }

    #[test]
    fn source_inspection_checks_direct_scalar_returns_with_unrelated_imports() {
        let inspect = |source: &str| {
            inspect_source_item_count::<4, 2>(
                SourceInspection {
                    input: "library.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        let declarations = "struct Marker; use self::Marker as Imported; ";
        assert_eq!(
            inspect(&std::format!(
                "{declarations}fn read(value: u8) -> u8 {{ value }}"
            ))
            .unwrap(),
            3,
        );

        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ ";
        let source = std::format!(
            "{prefix}{declarations}fn read(value: u8) -> bool {{ value }}"
        );
        assert_eq!(
            inspect(&source).unwrap_err().as_str(),
            "library.rs:2:83: returned parameter type does not match the declared return type at bytes 93..98",
        );
    }

    #[test]
    fn source_inspection_resolves_self_imported_scalar_signature_types() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let mismatch = "returned parameter type does not match the declared return type";
        for (newline, local_start) in [("\n", 96), ("\r\n", 97)]
        {
            let prefix = std::format!("// caf\u{e9} \u{1f980}{newline}/* \u{03bb} */ ");
            let local = std::format!(
                "{prefix}type Byte = u8; use self::Byte as Input; \
                 fn read(value: Input) -> bool {{ value }}"
            );
            assert_source_inspection_span(
                &request,
                &local,
                "value",
                (2, 82),
                local_start..local_start + 5,
                mismatch,
            );
            let valid = local.replace("-> bool", "-> Input");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(3));
            assert_eq!(
                parse_inspected_source::<4, 1>(
                    &request,
                    &valid.replace("self::Byte", "crate::Byte"),
                ),
                Ok(3),
            );

            let unavailable = std::format!(
                "{prefix}use crate::Remote as Input; \
                 fn read(value: Input) -> bool {{ value }}"
            );
            assert_eq!(parse_inspected_source::<4, 1>(&request, &unavailable), Ok(2));
        }
    }

    #[test]
    fn source_inspection_resolves_chained_local_alias_and_import_signature_types() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let mismatch = "returned parameter type does not match the declared return type";
        for (newline, local_start) in [("\n", 114), ("\r\n", 115)] {
            let prefix = std::format!("// caf\u{e9} \u{1f980}{newline}/* \u{03bb} */ ");
            let local = std::format!(
                "{prefix}type Input = Word; use self::Byte as Word; type Byte = u8; \
                 fn read(value: Input) -> bool {{ value }}"
            );
            assert_source_inspection_span(
                &request,
                &local,
                "value",
                (2, 100),
                local_start..local_start + 5,
                mismatch,
            );
            let valid = local.replace("-> bool", "-> Input");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(4));
        }
    }

    #[test]
    fn source_inspection_rejects_cyclic_method_signature_aliases() {
        let inspect = |source: &str| {
            inspect_source_item_count::<4, 4>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        let valid = "type First = Second; type Second = u8; \
            trait Inspect { fn read(&self, value: First) -> Second; }";
        assert_eq!(inspect(valid).unwrap(), 3);

        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ ";
        let source = std::format!(
            "{prefix}type First = Second; type Second = First; \
                trait Inspect {{ fn read(&self, value: ((First))) -> u8; }}"
        );
        assert_eq!(
            inspect(&source).unwrap_err().as_str(),
            "example.rs:2:91: cyclic local type alias in function signature at bytes 101..106",
        );
    }

    #[test]
    fn source_inspection_checks_direct_boolean_literal_returns() {
        let inspect = |source: &str, enabled: &[&str]| {
            inspect_source_item_count::<4, 2>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(enabled).unwrap(),
                },
                source,
            )
        };
        let valid = "fn enabled() -> Flag { true } fn disabled() -> bool { false } \
            fn raw(r#true: u8) -> u8 { r#true } type Flag = bool;";
        assert_eq!(inspect(valid, &[]).unwrap(), 4);
        let expression = "fn cast() -> u8 { false as u8 }";
        assert_eq!(inspect(expression, &[]).unwrap(), 1);

        let forward = "// caf\u{e9}\r\n/* \u{03bb} */ pub fn flag() -> Word { false }\r\n\
            pub type Word = u8;\r\n";
        assert_eq!(
            inspect(forward, &[]).unwrap_err().as_str(),
            "example.rs:2:33: returned Boolean literal does not match the declared return type at bytes 43..48",
        );

        let gated = "#[cfg(feature = \"check\")] fn flag() -> u8 { true }";
        assert_eq!(inspect(gated, &[]).unwrap(), 0);
        assert!(
            inspect(gated, &["check"])
                .unwrap_err()
                .as_str()
                .contains("returned Boolean literal does not match the declared return type")
        );
    }

    #[test]
    fn source_inspection_checks_suffixed_integer_returns() {
        let inspect = |source: &str| {
            inspect_source_item_count::<4, 2>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        let valid = "fn limit() -> Word { 0xff_u8 } type Word = u8; \
            fn unsuffixed() -> u8 { 7 } fn cast() -> u8 { 1u16 as u8 }";
        assert_eq!(inspect(valid).unwrap(), 4);
        let mismatch = "// caf\u{e9}\r\n/* \u{03bb} */ pub fn limit() -> Word { 0x2a_u16 }\r\n\
            pub type Word = u8;\r\n";
        assert_eq!(
            inspect(mismatch).unwrap_err().as_str(),
            "example.rs:2:34: returned integer literal type does not match the declared return type at bytes 44..52",
        );
    }

    #[test]
    fn source_inspection_checks_parenthesized_scalar_returns() {
        let inspect = |source: &str| {
            inspect_source_item_count::<4, 2>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        let valid = "fn flag() -> bool { (( /* comment */ true )) } \
            fn tuple() -> (bool,) { (true,) } \
            fn cast() -> u8 { (1u16) as u8 } \
            fn statement() { (false); }";
        assert_eq!(inspect(valid).unwrap(), 4);
        let mismatch = "// caf\u{e9}\r\n\
            /* \u{03bb} */ pub fn flag(r#value: bool) -> u8 { (( /* inner */ r#value )) }\r\n";
        assert_eq!(
            inspect(mismatch).unwrap_err().as_str(),
            "example.rs:2:59: returned parameter type does not match the declared return type at bytes 69..76",
        );
        let literal = "pub fn flag() -> u8 { ((false)) }";
        assert_eq!(
            inspect(literal).unwrap_err().as_str(),
            "example.rs:1:25: returned Boolean literal does not match the declared return type at bytes 24..29",
        );
    }

    #[test]
    fn source_inspection_rejects_an_explicitly_empty_input_path() {
        let arguments = ["", "--target-os", "linux", "--features"].map(Text::from);
        let mut names = [""; SourceFeatures::MAX_NAMES];
        let Err(error) = parse_source_inspection(&arguments, &mut names) else {
            panic!("expected an empty source path to be rejected");
        };
        assert_eq!(error.as_str(), "expected a nonempty source inspection input path");
    }

    #[test]
    fn source_inspection_read_error_quotes_the_path() {
        let message = source_inspection_read_message(mrml_runtime::FileError::InvalidUtf8.into());
        let error = source_inspection_read_error("caf\u{e9}\nfile.rs", message.as_str());
        assert_eq!(
            error.as_str(),
            "could not read source \"caf\u{e9}\\nfile.rs\": file is not valid UTF-8 text",
        );
    }

    #[test]
    fn supplied_source_inspection_reports_declared_edges_by_input_ordinal() {
        let arguments = [
            "--edge", "0:second=2", "--edge", "0:first=1",
            "--target-os", "windows", "--features", "--",
            "root.rs", "repeated.rs", "repeated.rs",
        ]
        .map(Text::from);
        let mut paths = std::vec::Vec::new();
        let mut records = std::vec::Vec::new();
        let result = inspect_source_set_json(
            &arguments,
            |request, prefix| {
                assert!(!prefix);
                paths.push(Text::from(request.input));
                let source = if request.input == "root.rs" {
                    "mod first; mod second;"
                } else {
                    "fn leaf() {}"
                };
                inspect_source_json_text::<1, 0>(request, source, true, prefix)
            },
            |record| {
                records.push(mrml_json::stringify(record));
                Ok(())
            },
        );
        assert_eq!(
            result.unwrap_err().as_str(),
            "source inspection failed for one or more files",
        );
        assert_eq!(
            paths.iter().map(Text::as_str).collect::<std::vec::Vec<_>>(),
            ["root.rs", "repeated.rs", "repeated.rs"],
        );
        assert_eq!(
            records.iter().map(Text::as_str).collect::<std::vec::Vec<_>>(),
            [
                concat!(
                    r#"{"declaration":{"name":"first","name_span":{"byte_end":9,"byte_start":4},"span":{"byte_end":10,"byte_start":0}},"#,
                    r#""inspection":{"diagnostic":{"message":"source parsing failed","span":{"byte_end":3,"byte_start":0,"column":1,"line":1}},"path":"root.rs","status":"error"},"#,
                    r#""supplied_children":[{"declaration_verified":false,"name":"second","unit":2},{"declaration_verified":true,"name":"first","unit":1}],"unit":0}"#,
                ),
                r#"{"declaration":null,"inspection":{"active_items":1,"path":"repeated.rs","status":"ok"},"supplied_children":[],"unit":1}"#,
                r#"{"declaration":null,"inspection":{"active_items":1,"path":"repeated.rs","status":"ok"},"supplied_children":[],"unit":2}"#,
            ],
        );
    }

    #[test]
    fn supplied_source_inspection_rejects_invalid_edges_before_opening_inputs() {
        for (edges, message) in [
            (&["--edge", "invalid"][..], "expected --edge PARENT:NAME=CHILD"),
            (&["--edge", "0:=1"][..], "expected --edge PARENT:NAME=CHILD"),
            (&["--edge", "3:child=1"][..], "source inspection edge parent 3 is not supplied"),
            (&["--edge", "0:child=3"][..], "source inspection edge child 3 is not supplied"),
            (&["--edge", "0:child=0"][..], "source inspection edge cannot point to its own parent"),
            (&["--edge", "0:child=1", "--edge", "0:child=1"][..], "duplicate source inspection edge 0:child"),
            (&["--edge", "0:child=1", "--edge", "0:child=2"][..], "duplicate source inspection edge 0:child"),
        ] {
            let arguments = edges
                .iter()
                .copied()
                .chain(["--target-os", "windows", "--features", "--", "root.rs", "first.rs", "second.rs"])
                .map(Text::from)
                .collect::<std::vec::Vec<_>>();
            let error = inspect_source_set_json(
                &arguments,
                |_, _| panic!("invalid metadata must refuse before reading a source"),
                |_| panic!("invalid metadata must refuse before writing a record"),
            )
            .unwrap_err();
            assert_eq!(error.as_str(), message);
        }
    }

    #[test]
    fn source_inspection_batch_preserves_path_order_and_bounds() {
        let args = |rest: &[&str]| {
            ["--target-os", "windows", "--features"]
                .into_iter()
                .chain(rest.iter().copied())
                .map(Text::from)
                .collect::<std::vec::Vec<_>>()
        };
        let expected = ["first.rs", "caf\u{e9}.rs", "--dash.rs", "first.rs"];
        let mut tail = std::vec!["trace", "--"];
        tail.extend(expected);
        let arguments = args(&tail);
        let mut names = [""; SourceFeatures::MAX_NAMES];
        let parsed = parse_source_inspection_batch(&arguments, &mut names).unwrap();
        let paths = parsed.inputs.iter().map(Text::as_str).collect::<std::vec::Vec<_>>();
        assert_eq!(paths, expected);
        assert_eq!(parsed.target, TargetLayout::hosted_x86_64(HostedTargetOs::Windows));
        assert_eq!(parsed.features, SourceFeatures::new(&["trace"]).unwrap());

        let long_path = "\u{e9}".repeat(MAX_SOURCE_INSPECTION_BATCH_PATH_BYTES / 2 + 1);
        for tail in [&[][..], &["--"][..], &["--", ""][..], &["--", long_path.as_str()][..]] {
            let arguments = args(tail);
            let mut names = [""; SourceFeatures::MAX_NAMES];
            assert!(parse_source_inspection_batch(&arguments, &mut names).is_err());
        }
        let mut tail = std::vec!["--"];
        tail.extend(core::iter::repeat_n("file.rs", MAX_SOURCE_INSPECTION_BATCH_INPUTS));
        let arguments = args(&tail);
        let mut names = [""; SourceFeatures::MAX_NAMES];
        assert_eq!(
            parse_source_inspection_batch(&arguments, &mut names).unwrap().inputs.len(),
            MAX_SOURCE_INSPECTION_BATCH_INPUTS,
        );
        tail.push("over-limit.rs");
        let arguments = args(&tail);
        let mut names = [""; SourceFeatures::MAX_NAMES];
        assert!(parse_source_inspection_batch(&arguments, &mut names).is_err());
    }

    #[test]
    fn source_inspection_batch_repeats_an_error_around_a_success() {
        let bad = "z review caf\u{e9}/input.rs";
        let good = "alpha/./input.rs";
        let arguments = ["--target-os", "linux", "--features", "--", bad, good, bad].map(Text::from);
        let mut output = std::vec::Vec::new();

        let result = inspect_sources_json(
            &arguments,
            |request| {
                let source = if request.input == bad {
                    "// caf\u{e9}\r\nstruct Entry\r\n"
                } else {
                    assert_eq!(request.input, good);
                    "struct Entry;"
                };
                let result = parse_inspected_source::<1, 1>(request, source);
                let record = source_inspection_json(request.input, source, &result);
                (record, result.map(|_| ()).map_err(|_| anyhow!("source inspection failed")))
            },
            |record| {
                output.push(mrml_json::stringify(record));
                Ok(())
            },
        );
        assert_eq!(
            result.unwrap_err().as_str(),
            "source inspection failed for one or more files",
        );
        let failure = concat!(
            r#"{"diagnostic":{"message":"expected `{`, `(`, or `;` after the struct name","span":{"byte_end":22,"byte_start":22,"column":13,"line":2}},"path":"z review "#,
            "caf\u{e9}",
            r#"/input.rs","status":"error"}"#,
        );
        let success = r#"{"active_items":1,"path":"alpha/./input.rs","status":"ok"}"#;
        let records = output.iter().map(|record| record.as_str()).collect::<std::vec::Vec<_>>();
        assert_eq!(records, [failure, success, failure]);
    }

    #[test]
    fn source_inspection_batch_preserves_argument_order_for_distinct_errors() {
        let check_order = |inputs: &[&str], expected: &[&str]| {
            let arguments = ["--target-os", "linux", "--features", "--"]
                .into_iter()
                .chain(inputs.iter().copied())
                .map(Text::from)
                .collect::<std::vec::Vec<_>>();
            let mut output = std::vec::Vec::new();
            let result = inspect_sources_json(
                &arguments,
                |request| {
                    let source = match request.input {
                        "zeta.rs" => "// example\n\nstruct ;\n",
                        "alpha.rs" => "enum ;\n",
                        "valid.rs" => "struct Ready;\n",
                        "unicode.rs" => "// caf\u{e9}\r\nstruct Entry \u{201c}\r\n",
                        "generic.rs" => "trait Width<T, U> {} trait Supported: Width<u8,, u16> {}\n",
                        other => panic!("unexpected input path: {other}"),
                    };
                    let result = parse_inspected_source::<3, 1>(request, source);
                    let record = source_inspection_json(request.input, source, &result);
                    (record, result.map(|_| ()).map_err(|_| anyhow!("source inspection failed")))
                },
                |record| {
                    output.push(mrml_json::stringify(record));
                    Ok(())
                },
            );
            assert_eq!(
                result.unwrap_err().as_str(),
                "source inspection failed for one or more files",
            );
            let records = output.iter().map(|record| record.as_str()).collect::<std::vec::Vec<_>>();
            assert_eq!(records.as_slice(), expected);
        };
        check_order(
            &["zeta.rs", "alpha.rs"],
            &[
                r#"{"diagnostic":{"message":"expected a name after `struct`","span":{"byte_end":20,"byte_start":19,"column":8,"line":3}},"path":"zeta.rs","status":"error"}"#,
                r#"{"diagnostic":{"message":"expected a name after `enum`","span":{"byte_end":6,"byte_start":5,"column":6,"line":1}},"path":"alpha.rs","status":"error"}"#,
            ],
        );
        check_order(
            &["valid.rs", "unicode.rs", "generic.rs"],
            &[
                r#"{"active_items":1,"path":"valid.rs","status":"ok"}"#,
                r#"{"diagnostic":{"message":"unexpected character `\\u{201c}`","span":{"byte_end":26,"byte_start":23,"column":14,"line":2}},"path":"unicode.rs","status":"error"}"#,
                r#"{"diagnostic":{"message":"source parsing failed","span":{"byte_end":48,"byte_start":47,"column":48,"line":1}},"path":"generic.rs","status":"error"}"#,
            ],
        );
    }

    #[test]
    fn source_inspection_batch_keeps_shared_features_and_zero_item_success() {
        let inspect = |inputs: &[&str]| {
            let arguments = ["--target-os", "linux", "--features", "trace", "--"]
                .into_iter()
                .chain(inputs.iter().copied())
                .map(Text::from)
                .collect::<std::vec::Vec<_>>();
            let mut records = std::vec::Vec::new();
            let outcome = inspect_sources_json(
                &arguments,
                |request| {
                    let source = match request.input {
                        "--dash.rs" => "#[cfg(feature = \"trace\")]\nfn enabled() {}\n",
                        "bad.rs" => "struct ;\n",
                        "inactive.rs" => {
                            "#[cfg(any(windows, not(feature = \"trace\")))]\nfn optional() {}\n"
                        }
                        other => panic!("unexpected input path: {other}"),
                    };
                    let result = parse_inspected_source::<1, 1>(request, source);
                    let record = source_inspection_json(request.input, source, &result);
                    (record, result.map(|_| ()).map_err(|_| anyhow!("source inspection failed")))
                },
                |record| {
                    records.push(mrml_json::stringify(record));
                    Ok(())
                },
            );
            (outcome, records)
        };

        let enabled = r#"{"active_items":1,"path":"--dash.rs","status":"ok"}"#;
        let failed = r#"{"diagnostic":{"message":"expected a name after `struct`","span":{"byte_end":8,"byte_start":7,"column":8,"line":1}},"path":"bad.rs","status":"error"}"#;
        let inactive = r#"{"active_items":0,"path":"inactive.rs","status":"ok"}"#;

        let (outcome, records) = inspect(&["--dash.rs", "bad.rs", "inactive.rs"]);
        assert_eq!(outcome.unwrap_err().as_str(), "source inspection failed for one or more files");
        let records = records.iter().map(|record| record.as_str()).collect::<std::vec::Vec<_>>();
        assert_eq!(records, [enabled, failed, inactive]);

        let (outcome, records) = inspect(&["--dash.rs", "inactive.rs"]);
        outcome.unwrap();
        let records = records.iter().map(|record| record.as_str()).collect::<std::vec::Vec<_>>();
        assert_eq!(records, [enabled, inactive]);
    }

    #[test]
    fn source_inspection_batch_stops_after_second_record_write_error() {
        let arguments =
            ["--target-os", "linux", "--features", "--", "first.rs", "second.rs", "third.rs"]
                .map(Text::from);
        let mut inspected = std::vec::Vec::new();
        let mut attempted = std::vec::Vec::new();
        let mut written = std::vec::Vec::new();

        let result = inspect_sources_json(
            &arguments,
            |request| {
                inspected.push(Text::from(request.input));
                (source_inspection_json(request.input, "", &Ok(1)), Ok(()))
            },
            |record| {
                let path = record.get("path").and_then(mrml_json::Value::as_str).unwrap();
                attempted.push(Text::from(path));
                if attempted.len() == 2 {
                    return Err(anyhow!("fixture writer refused the second record"));
                }
                written.push(mrml_json::stringify(record));
                Ok(())
            },
        );

        assert_eq!(result.unwrap_err().as_str(), "fixture writer refused the second record");
        assert_eq!(
            inspected.iter().map(Text::as_str).collect::<std::vec::Vec<_>>(),
            ["first.rs", "second.rs"],
        );
        assert_eq!(
            attempted.iter().map(Text::as_str).collect::<std::vec::Vec<_>>(),
            ["first.rs", "second.rs"],
        );
        assert_eq!(written, [r#"{"active_items":1,"path":"first.rs","status":"ok"}"#]);
    }

    #[test]
    fn source_inspection_json_read_error_preserves_path_without_span() {
        let path = "fixtures\\caf\u{e9}\\missing.rs";
        let message = "failed to open file";
        let record = source_inspection_error_json(path, message, None);
        let json = mrml_json::stringify(&record);
        let parsed = mrml_json::parse(&json).unwrap();
        assert_eq!(parsed.get("path").and_then(mrml_json::Value::as_str), Some(path));
        assert_eq!(parsed.get("status").and_then(mrml_json::Value::as_str), Some("error"));
        assert!(parsed.get("active_items").is_none());
        let diagnostic = parsed.get("diagnostic").unwrap();
        assert_eq!(
            diagnostic.get("message").and_then(mrml_json::Value::as_str),
            Some(message),
        );
        assert!(diagnostic.get("span").is_some_and(mrml_json::Value::is_null));
    }

    #[test]
    fn source_inspection_json_preserves_path_and_source_span() {
        let path = "fixtures\\quoted\"name.rs";
        let request = SourceInspection {
            input: path,
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let check = |source: &str| {
            let result = parse_inspected_source::<1, 1>(&request, source);
            let record = source_inspection_json(path, source, &result);
            let serialized = mrml_json::stringify(&record);
            assert!(!serialized.contains("private comment"));
            let parsed = mrml_json::parse(&serialized).unwrap();
            assert_eq!(
                parsed.get("path").and_then(mrml_json::Value::as_str),
                Some(path),
            );
            parsed
        };

        let valid = check("// private comment caf\u{e9}\r\n/* \u{03bb} */ struct Entry;");
        assert_eq!(valid.get("status").and_then(mrml_json::Value::as_str), Some("ok"));
        assert_eq!(valid.get("active_items").and_then(mrml_json::Value::as_u64), Some(1));
        assert!(valid.get("diagnostic").is_none());

        for (suffix, column, start, end) in [("\r\n", 21, 47, 47), (" =\r\n", 22, 48, 49)] {
            let source =
                std::format!("// private comment caf\u{e9}\r\n/* \u{03bb} */ struct Entry{suffix}");
            let invalid = check(&source);
            assert_eq!(invalid.get("status").and_then(mrml_json::Value::as_str), Some("error"));
            assert!(invalid.get("active_items").is_none());
            let diagnostic = invalid.get("diagnostic").unwrap();
            assert_eq!(
                diagnostic.get("message").and_then(mrml_json::Value::as_str),
                Some("expected `{`, `(`, or `;` after the struct name"),
            );
            let span = diagnostic.get("span").unwrap();
            for (field, expected) in
                [("line", 2), ("column", column), ("byte_start", start), ("byte_end", end)]
            {
                assert_eq!(span.get(field).and_then(mrml_json::Value::as_u64), Some(expected));
            }
        }
    }

    #[test]
    fn source_inspection_distinguishes_raw_struct_names_from_reserved_keywords() {
        let inspect = |source: &str| {
            inspect_source_item_count::<1, 1>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };

        assert_eq!(inspect("struct r#gen;").unwrap(), 1);
        assert_eq!(
            inspect("struct gen;").unwrap_err().as_str(),
            "example.rs:1:8: expected a name after `struct` at bytes 7..10",
        );
        assert_eq!(
            inspect("struct r#gen =").unwrap_err().as_str(),
            "example.rs:1:14: expected `{`, `(`, or `;` after the struct name at bytes 13..14",
        );
    }

    fn assert_source_inspection_span(
        request: &SourceInspection<'_>,
        source: &str,
        token: &str,
        (line, column): (usize, usize),
        bytes: core::ops::Range<usize>,
        message: &str,
    ) {
        let result = parse_inspected_source::<4, 1>(request, source);
        let error = *result.as_ref().unwrap_err();
        assert_eq!(error.span.map(|span| span.start..span.end), Some(bytes.clone()));
        assert_eq!(source.get(bytes.clone()), Some(token));
        assert_eq!(error.message(), message);

        let expected_span = mrml_json::object([
            ("byte_start", bytes.start.into()),
            ("byte_end", bytes.end.into()),
            ("line", line.into()),
            ("column", column.into()),
        ]);
        let expected_record = mrml_json::object([
            (
                "diagnostic",
                mrml_json::object([("message", message.into()), ("span", expected_span)]),
            ),
            ("path", request.input.into()),
            ("status", "error".into()),
        ]);
        assert_eq!(source_inspection_json(request.input, source, &result), expected_record);

        let rendered = format_compile_error(request.input, source, error);
        assert_eq!(
            rendered.as_str(),
            std::format!(
                "{}:{line}:{column}: {message} at bytes {}..{}",
                request.input,
                bytes.start,
                bytes.end,
            ),
        );
    }

    #[test]
    fn source_inspection_reports_separator_after_nested_trait_argument() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, separator_start, close_end) in [("\n", 76, 94), ("\r\n", 79, 98)] {
            let source = std::format!(
                "trait Marker<T, U> {{}}{newline}struct Host;{newline}impl Marker<Option<u8>{newline}\t/* caf\u{e9} \u{1f980} */ bool> for Host {{}}{newline}",
            );
            assert_source_inspection_span(
                &request,
                &source,
                "bool",
                (4, 15),
                separator_start..separator_start + 4,
                "expected `,` after the nested trait argument",
            );

            let valid = source.replace("Option<u8>", "Option<u8>,");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(3));
            let higher_ranked = valid.replace("Option<u8>", "dyn for<'a> Iterator<Item = &'a u8>");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &higher_ranked), Ok(3));

            let deeper = source.replace("Option<u8>", "Option<Option<u8>>");
            let deeper_start = separator_start + "Option<>".len();
            assert_source_inspection_span(
                &request,
                &deeper,
                "bool",
                (4, 15),
                deeper_start..deeper_start + 4,
                "expected `,` after the nested trait argument",
            );
            let deeper_valid = deeper.replace("Option<Option<u8>>", "Option<Option<u8>>,");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &deeper_valid), Ok(3));

            let unclosed = valid.replace("bool>", "bool");
            assert_source_inspection_span(
                &request,
                &unclosed,
                "",
                (5, 1),
                close_end..close_end,
                "missing closing delimiter",
            );
        }
    }

    #[test]
    fn source_inspection_reports_separator_after_nested_field_type_argument() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, argument_start, close_end) in [("\n", 60, 69), ("\r\n", 62, 73)] {
            let source = std::format!(
                "struct Sample {{{newline}\tfield: Result<Option<u8>{newline}\t/* caf\u{e9} \u{1f980} */ bool>,{newline}}}{newline}",
            );
            assert_source_inspection_span(
                &request,
                &source,
                "bool",
                (3, 15),
                argument_start..argument_start + 4,
                "expected `,` after the nested field type argument",
            );

            let valid = source.replace("Option<u8>", "Option<u8>,");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(1));
            let higher_ranked = valid.replace("Option<u8>", "dyn for<'a> Iterator<Item = &'a u8>");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &higher_ranked), Ok(1));

            let deeper = source.replace("Option<u8>", "Option<Option<u8>>");
            let deeper_start = argument_start + "Option<>".len();
            assert_source_inspection_span(
                &request,
                &deeper,
                "bool",
                (3, 15),
                deeper_start..deeper_start + 4,
                "expected `,` after the nested field type argument",
            );
            let deeper_valid = deeper.replace("Option<Option<u8>>", "Option<Option<u8>>,");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &deeper_valid), Ok(1));

            for (unclosed, eof) in [
                (valid.replace("bool>", "bool"), close_end),
                (source.replace("bool>", "next: bool"), close_end + "next:".len()),
            ] {
                assert_source_inspection_span(
                    &request,
                    &unclosed,
                    "",
                    (5, 1),
                    eof..eof,
                    "missing closing delimiter",
                );
            }
        }
    }

    #[test]
    fn source_inspection_reports_separator_after_nested_parameter_type_argument() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, argument_start, close_end) in [("\n", 55, 67), ("\r\n", 57, 71)] {
            let source = std::format!(
                "fn sample({newline}\tvalue: Result<Option<u8>{newline}\t/* caf\u{e9} \u{1f980} */ bool>,{newline}) {{}}{newline}",
            );
            assert_source_inspection_span(
                &request,
                &source,
                "bool",
                (3, 15),
                argument_start..argument_start + 4,
                "expected `,` after the nested parameter type argument",
            );
            let valid = source.replace("Option<u8>", "Option<u8>,");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(1));
            let bound = valid.replace("Option<u8>", "dyn for<'a> Iterator<Item = &'a u8>");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &bound), Ok(1));
            let unclosed = valid.replace("bool>", "bool");
            assert_source_inspection_span(
                &request,
                &unclosed,
                "",
                (5, 1),
                close_end..close_end,
                "missing closing delimiter",
            );
        }
    }

    #[test]
    fn source_inspection_reports_separator_after_nested_return_type_argument() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, argument_start, close_end) in [("\n", 51, 69), ("\r\n", 52, 71)] {
            let source = std::format!(
                "fn sample() -> Result<Option<u8>{newline}\t/* caf\u{e9} \u{1f980} */ bool> {{ loop {{}} }}{newline}",
            );
            assert_source_inspection_span(
                &request,
                &source,
                "bool",
                (2, 15),
                argument_start..argument_start + 4,
                "expected `,` after the nested return type argument",
            );
            let valid = source.replace("Option<u8>", "Option<u8>,");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(1));
            let with_where = valid.replace("bool> {", "bool> where u8: Copy {");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &with_where), Ok(1));
            let unclosed = valid.replace("bool>", "bool");
            assert_source_inspection_span(
                &request,
                &unclosed,
                "",
                (3, 1),
                close_end..close_end,
                "missing closing delimiter",
            );
        }
        assert_source_inspection_span(
            &request,
            "fn sample() -> Result<Option<u8>, bool>",
            "",
            (1, 40),
            39..39,
            "expected `{` to start the function body",
        );
    }

    #[test]
    fn source_inspection_reports_named_field_separator_after_path_types() {
        const QUALIFIED: &str = concat!(
            "type Word = u8;\r\n",
            "struct Qualified {\r\n",
            "\tfirst: crate::Word /* type */\r\n",
            "\t/* caf\u{e9} \u{1f980} */ r#type: bool,\r\n",
            "}\r\n",
        );
        const GENERIC: &str = concat!(
            "struct GenericField {\n",
            "\tfirst: Option<Result<fn(arg: u8), bool>> /* type */\n",
            "\t/* caf\u{e9} \u{1f980} */ r#type: bool,\n",
            "}\n",
        );
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (source, line, bytes, items) in [(QUALIFIED, 4, 87..93, 2), (GENERIC, 3, 93..99, 1)] {
            assert_source_inspection_span(
                &request,
                source,
                "r#type",
                (line, 15),
                bytes,
                "expected a comma between struct fields",
            );
            let valid = source.replace(" /* type */", " /* type */,");
            assert_eq!(parse_inspected_source::<2, 1>(&request, &valid), Ok(items));
        }
    }

    #[test]
    fn source_inspection_reports_missing_named_enum_variant_field_comma() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, byte_start) in [("\n", 62), ("\r\n", 65)] {
            let source = std::format!(
                "#[repr(u8)]{newline}enum Sample {{ Pair {{{newline}\tfirst: u8{newline}\t/* caf\u{e9} \u{1f980} */ r#type: bool,{newline}}}, Idle }}{newline}",
            );
            assert_source_inspection_span(
                &request,
                &source,
                "r#type",
                (4, 15),
                byte_start..byte_start + 6,
                "expected a comma between enum variant fields",
            );
            let valid = source.replace("first: u8", "first: u8,");
            assert_eq!(parse_inspected_source::<1, 1>(&request, &valid), Ok(1));
        }

        let source = concat!(
            "type Word = u8;\n",
            "#[repr(C)]\n",
            "enum Sample { Pair {\n",
            "\tfirst: crate::Word\n",
            "\t/* caf\u{e9} \u{1f980} */ r#type: bool,\n",
            "}, Other(u8, bool), Idle }\n",
        );
        assert_source_inspection_span(
            &request,
            source,
            "r#type",
            (5, 15),
            86..92,
            "expected a comma between enum variant fields",
        );
        let valid = source.replace("first: crate::Word", "first: crate::Word,");
        assert_eq!(parse_inspected_source::<2, 1>(&request, &valid), Ok(2));
    }

    #[test]
    fn source_inspection_reports_missing_named_struct_field_comma() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, byte_start) in [("\n", 45), ("\r\n", 47)] {
            let source = std::format!(
                "struct Sample {{{newline}\tfirst: u8{newline}\t/* caf\u{e9} \u{1f980} */ r#type: bool,{newline}}}{newline}",
            );
            assert_source_inspection_span(
                &request,
                &source,
                "r#type",
                (3, 15),
                byte_start..byte_start + 6,
                "expected a comma between struct fields",
            );

            let valid = source.replace("first: u8", "first: u8,");
            assert_eq!(parse_inspected_source::<1, 1>(&request, &valid), Ok(1));
        }

        let compound = "type Word = u8;\nstruct Sample { callback: fn(arg: u8), value: crate::Word }\n";
        assert_eq!(parse_inspected_source::<2, 1>(&request, compound), Ok(2));
    }

    #[test]
    fn source_inspection_checks_struct_field_spans_across_line_endings() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (endings, missing_colon_start, duplicate_start) in [
            (["\n"; 7], 78, 101),
            (["\r\n"; 7], 81, 105),
            (["\r\n", "\n", "\r\n", "\n", "\r\n", "\n", "\r\n"], 80, 103),
        ] {
            let module = |first_field: &str, second_field: &str| {
                let mut source = std::string::String::new();
                for (line, ending) in [
                    "struct Marker;",
                    "struct Pair(u8, bool);",
                    "struct Sample {",
                    first_field,
                    second_field,
                    "}",
                    "fn ready() {}",
                ]
                .into_iter()
                .zip(endings)
                {
                    source.push_str(line);
                    source.push_str(ending);
                }
                source
            };

            let valid = module("\t/* caf\u{e9} \u{1f980} */ value: u8,", "\tready: bool,");
            let inspected = parse_inspected_source::<4, 1>(&request, &valid);
            assert_eq!(inspected, Ok(4));

            let missing_colon = module("\t/* caf\u{e9} \u{1f980} */ value u8,", "\tready: bool,");
            assert_source_inspection_span(
                &request,
                &missing_colon,
                "u8",
                (4, 21),
                missing_colon_start..missing_colon_start + 2,
                "expected `:` after the struct field name",
            );

            let duplicate =
                module("\t/* caf\u{e9} \u{1f980} */ value: u8,", "\t/* caf\u{e9} \u{1f980} */ r#value: u16,");
            assert_source_inspection_span(
                &request,
                &duplicate,
                "r#value",
                (5, 15),
                duplicate_start..duplicate_start + 7,
                "struct field name already declared",
            );
        }
    }

    #[test]
    fn source_inspection_counts_unicode_scalars_before_parse_error() {
        let request = SourceInspection {
            input: "example.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let message = "expected `{`, `(`, or `;` after the struct name";
        for (newline, start) in [("\n", 52), ("\r\n", 53)] {
            let source = std::format!("// heading{newline}\tconst MARK: char = '\u{1f980}'; struct Entry ={newline}");
            let result = parse_inspected_source::<2, 1>(&request, &source);
            let record = source_inspection_json(request.input, &source, &result);
            let diagnostic = record.get("diagnostic").unwrap();
            assert_eq!(diagnostic.get("message").and_then(mrml_json::Value::as_str), Some(message));
            let span = diagnostic.get("span").unwrap();
            let end = start + 1;
            for (field, expected) in
                [("line", 2), ("column", 39), ("byte_start", start), ("byte_end", end)]
            {
                assert_eq!(span.get(field).and_then(mrml_json::Value::as_u64), Some(expected));
            }

            let rendered = format_compile_error(request.input, &source, result.unwrap_err());
            assert_eq!(
                rendered.as_str(),
                std::format!("example.rs:2:39: {message} at bytes {start}..{end}"),
            );
        }
    }

    #[test]
    fn source_inspection_preserves_bom_diagnostic_byte_spans() {
        let request = SourceInspection {
            input: "example.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (source, column, bytes) in [
            ("struct Ready =\n", 14, 13..14),
            ("\u{feff}struct Ready =\n", 15, 16..17),
        ] {
            assert_source_inspection_span(
                &request,
                source,
                "=",
                (1, column),
                bytes,
                "expected `{`, `(`, or `;` after the struct name",
            );
        }
    }

    #[test]
    fn source_inspection_escapes_unexpected_characters() {
        let request = SourceInspection {
            input: "example.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, start) in [("\n", 43), ("\r\n", 44)] {
            let prefix = std::format!("// heading{newline}\t/* cafe\u{301} \u{1f980} */ struct Entry ");
            let valid = std::format!("{prefix};{newline}");
            assert_eq!(parse_inspected_source::<2, 1>(&request, &valid), Ok(1));

            for (character, width, message) in [
                ('\u{201c}', 3, r"unexpected character `\u{201c}`"),
                ('\u{1b}', 1, r"unexpected character `\u{1b}`"),
            ] {
                let end = start + width;
                let source = std::format!("{prefix}{character}{newline}");
                let result = parse_inspected_source::<2, 1>(&request, &source);
                let record = source_inspection_json(request.input, &source, &result);
                let diagnostic = record.get("diagnostic").unwrap();
                assert_eq!(
                    diagnostic.get("message").and_then(mrml_json::Value::as_str),
                    Some(message),
                );
                let span = diagnostic.get("span").unwrap();
                for (field, expected) in
                    [("line", 2), ("column", 29), ("byte_start", start), ("byte_end", end)]
                {
                    assert_eq!(span.get(field).and_then(mrml_json::Value::as_u64), Some(expected));
                }

                let rendered = format_compile_error(request.input, &source, result.unwrap_err());
                assert_eq!(
                    rendered.as_str(),
                    std::format!("example.rs:2:29: {message} at bytes {start}..{end}"),
                );
            }
        }
    }

    #[test]
    fn source_inspection_checks_active_function_parameter_bindings() {
        let inspect = |source: &str, enabled: &[&str]| {
            inspect_source_item_count::<2, 4>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(enabled).unwrap(),
                },
                source,
            )
        };
        let distinct = "fn first(value: u8, r#other: bool, _: u8, _: u8) {} fn second(value: bool) {}";
        assert_eq!(inspect(distinct, &[]).unwrap(), 2);
        let excluded = "#[cfg(any())] fn skipped(value: u8, r#value: u8) {}";
        assert_eq!(inspect(excluded, &[]).unwrap(), 0);
        let gated = "fn gated(value: u8, #[cfg(feature = \"duplicate\")] r#value: u8) {}";
        assert_eq!(inspect(gated, &[]).unwrap(), 1);
        assert!(
            inspect(gated, &["duplicate"])
                .unwrap_err()
                .as_str()
                .contains("duplicate function parameter name")
        );

        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ ";
        for (signature, expected) in [
            (
                "fn choose(value: u8, value: u8) {}",
                "example.rs:2:30: duplicate function parameter name at bytes 40..45",
            ),
            (
                "fn choose(value: u8, r#value: u8) {}",
                "example.rs:2:30: duplicate function parameter name at bytes 40..47",
            ),
            (
                "fn choose(r#value: u8, value: u8) {}",
                "example.rs:2:32: duplicate function parameter name at bytes 42..47",
            ),
        ] {
            let source = std::format!("{prefix}{signature}");
            assert_eq!(inspect(&source, &[]).unwrap_err().as_str(), expected);
        }
    }

    #[test]
    fn source_inspection_supplies_only_explicit_target_and_features() {
        let source = "#[cfg(all(unix, feature = \"trace\"))] fn tracing() {} fn always() {}";
        for (os, feature, expected) in [
            ("linux", Some("trace"), 2),
            ("windows", Some("trace"), 1),
            ("linux", None, 1),
        ] {
            let mut arguments = std::vec![
                Text::from("input.rs"),
                Text::from("--target-os"),
                Text::from(os),
                Text::from("--features"),
            ];
            arguments.extend(feature.map(Text::from));
            let mut names = [""; SourceFeatures::MAX_NAMES];
            let request = parse_source_inspection(&arguments, &mut names).unwrap();
            assert_eq!(inspect_source_item_count::<2, 0>(request, source).unwrap(), expected);
        }
    }

    #[test]
    fn source_inspection_omits_disabled_module_declarations() {
        let inspect = |source| {
            inspect_source_item_count::<1, 0>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        for source in [
            "#[cfg(any())] mod hidden { fn omitted() {} } fn visible() {}",
            "#[cfg(any())] mod hidden; fn visible() {}",
        ] {
            assert_eq!(inspect(source).unwrap(), 1);
        }

        let malformed = "#[cfg(any())] mod hidden { fn omitted() {}";
        assert!(
            inspect(malformed)
                .unwrap_err()
                .as_str()
                .contains("missing closing delimiter")
        );
    }

    #[test]
    fn source_inspection_omits_disabled_dependency_declarations() {
        let inspect = |source| {
            inspect_source_item_count::<1, 0>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };

        let valid = "#[cfg(any())] extern crate hidden as hidden_crate; \
            #[cfg(any())] use hidden::{deep::{Thing as Alias}, *}; \
            fn visible() {}";
        assert_eq!(inspect(valid).unwrap(), 1);

        let active_extern = "extern crate hidden; fn visible() {}";
        assert!(
            inspect(active_extern)
                .unwrap_err()
                .as_str()
                .contains("external crate loading requires the pinned Rust compiler")
        );

        let active_use = "use hidden; fn visible() {}";
        assert!(
            inspect(active_use)
                .unwrap_err()
                .as_str()
                .contains("expected a local alias")
        );

        let missing_semicolon = "#[cfg(any())] extern crate hidden";
        assert!(
            inspect(missing_semicolon)
                .unwrap_err()
                .as_str()
                .contains("expected `;`")
        );

        let missing_separator =
            "#[cfg(any())] use hidden::{Thing as Alias Other};";
        assert!(
            inspect(missing_separator)
                .unwrap_err()
                .as_str()
                .contains("expected `,` or `}` after an import alias")
        );
    }

    #[test]
    fn source_inspection_rejects_local_signature_alias_cycles() {
        let inspect = |source: &str, enabled: &[&str]| {
            inspect_source_item_count::<3, 2>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(enabled).unwrap(),
                },
                source,
            )
        };
        let forward = "type Reading = Later; fn read(value: Reading) -> r#Later { value } type Later = u8;";
        assert_eq!(inspect(forward, &[]).unwrap(), 3);
        let compound = "type Pair = (u8, bool); fn read(value: Pair) -> Pair { value }";
        assert_eq!(inspect(compound, &[]).unwrap(), 2);
        let gated = "#[cfg(feature = \"cycle\")] type Entry = Entry; \
            #[cfg(not(feature = \"cycle\"))] type Entry = u8; fn read(value: Entry) -> u8 { value }";
        assert_eq!(inspect(gated, &[]).unwrap(), 2);
        assert!(
            inspect(gated, &["cycle"])
                .unwrap_err()
                .as_str()
                .contains("cyclic local type alias in function signature")
        );

        let direct = "// caf\u{e9}\r\n/* \u{03bb} */ fn read(value: Loop) {} type Loop = Loop;";
        assert_eq!(
            inspect(direct, &[]).unwrap_err().as_str(),
            "example.rs:2:24: cyclic local type alias in function signature at bytes 34..38",
        );
        let mutual = "type Left = Right;\r\ntype Right = r#Left;\r\n/* \u{03bb} */ fn read() -> (r#Left) { 0 }";
        assert_eq!(
            inspect(mutual, &[]).unwrap_err().as_str(),
            "example.rs:3:23: cyclic local type alias in function signature at bytes 65..71",
        );
    }

    #[test]
    fn body_parser_keeps_named_binding_separate_from_initializer_expression() {
        use mrml_rustc::{BinaryOperator, ExprKind, ExpressionParser, Item, Parser};

        let source = "fn sample(input: u32) -> u32 { let r#type: u32 = (input + 1) * 2; r#type + 3 }";
        let module = Parser::new(source).parse_module::<1, 1>().unwrap();
        let [Some(Item::Function(function))] = module.items() else {
            panic!("expected one function");
        };
        let body = function.parse_body::<1>().unwrap();
        let [Some(local)] = body.locals() else {
            panic!("expected one named binding");
        };
        assert_eq!(local.name, "type");
        assert_eq!(local.ty.unwrap().text, "u32");
        assert!(local.initialized);
        let body_source = function.body_expression;
        assert_eq!(
            &body_source[local.name_span.start..local.name_span.end],
            "r#type",
        );
        assert_eq!(
            &body_source[local.initializer_span.start..local.initializer_span.end],
            "(input + 1) * 2",
        );
        assert_eq!(local.initializer, "(input + 1) * 2");
        assert_eq!(body.tail_expression, "r#type + 3");

        let expression = ExpressionParser::<8>::new(local.initializer).parse().unwrap();
        let ExprKind::Binary { operator: BinaryOperator::Multiply, left, .. } =
            expression.expression(expression.root()).unwrap().kind
        else {
            panic!("expected multiplication in the initializer");
        };
        assert!(matches!(
            expression.expression(left).unwrap().kind,
            ExprKind::Binary { operator: BinaryOperator::Add, .. }
        ));
    }

    #[test]
    fn source_inspection_reports_missing_type_alias_equals() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, byte_start) in [("\n", 25), ("\r\n", 26)] {
            let source = std::format!("// caf\u{e9} \u{1f980}{newline}type Count u32;{newline}");
            assert_source_inspection_span(
                &request,
                &source,
                "u32",
                (2, 12),
                byte_start..byte_start + 3,
                "expected `=` after the type alias name",
            );
            let valid = source.replace("Count u32", "Count = u32");
            assert_eq!(parse_inspected_source::<1, 1>(&request, &valid), Ok(1));
        }
    }


    #[test]
    fn source_inspection_reports_unsupported_generic_type_alias() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, byte_start) in [("\n", 26), ("\r\n", 27)] {
            let source = std::format!(
                "// caf\u{e9} \u{1f980}{newline}\
                 type Wrapper<T> = T;{newline}\
                 type Count = u32;{newline}"
            );
            assert_source_inspection_span(
                &request,
                &source,
                "<",
                (2, 13),
                byte_start..byte_start + 1,
                "generic type alias declarations are not supported",
            );

            let valid = source.replace("type Wrapper<T> = T;", "type Wrapper = u8;");
            assert_eq!(parse_inspected_source::<2, 1>(&request, &valid), Ok(2));
        }
    }

    #[test]
    fn source_inspection_locates_a_missing_type_alias_target_before_the_next_item() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, byte) in [("\n", 26), ("\r\n", 27)] {
            let prefix = std::format!("// caf\u{e9} \u{1f980}{newline}type Count =");
            for item in ["struct Following;", "type Following = u8;"] {
                let source = std::format!("{prefix}{newline}{item}{newline}");
                assert_source_inspection_span(
                    &request,
                    &source,
                    "",
                    (2, 13),
                    byte..byte,
                    "expected a type after `=` in the type alias",
                );
                let repaired = std::format!("{prefix} u8;{newline}{item}{newline}");
                assert_eq!(parse_inspected_source::<2, 1>(&request, &repaired), Ok(2));
            }

            let pointer = std::format!("{prefix}{newline}fn(u8) -> u8;{newline}");
            assert_eq!(parse_inspected_source::<1, 1>(&request, &pointer), Ok(1));
            let raw = std::format!("struct r#type;{newline}{prefix}{newline}r#type;{newline}");
            assert_eq!(parse_inspected_source::<2, 1>(&request, &raw), Ok(2));
        }
    }

    #[test]
    fn source_inspection_reports_separator_after_nested_reference_alias_type_argument() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, argument_start, close_end) in [("\n", 63, 70), ("\r\n", 64, 72)] {
            let source = std::format!(
                "pub type Handle = &'static Result<Option<u8>{newline}\t/* caf\u{e9} \u{1f980} */ bool>;{newline}",
            );
            assert_source_inspection_span(
                &request,
                &source,
                "bool",
                (2, 15),
                argument_start..argument_start + 4,
                "expected `,` after the nested reference alias type argument",
            );
            let valid = source.replace("Option<u8>", "Option<u8>,");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(1));
            let unclosed = valid.replace("bool>", "bool");
            assert_source_inspection_span(
                &request,
                &unclosed,
                "",
                (3, 1),
                close_end..close_end,
                "missing closing delimiter",
            );
        }
        assert_source_inspection_span(
            &request,
            "pub type Pair = Result<Option<u8>, bool>;\n",
            "Result<Option<u8>, bool>",
            (1, 17),
            16..40,
            "expected a simple type alias with a non-primitive name",
        );
    }

    #[test]
    fn source_inspection_reports_separator_after_nested_method_return_type_argument() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, argument_start, close_end) in [("\n", 220, 238), ("\r\n", 224, 244)] {
            let source = std::format!(concat!(
                "pub trait Convert {{ fn convert(value: Result<Option<u8>, bool>) -> Result<Option<u8>, bool>; }}{newline}",
                "pub struct Host;{newline}",
                "impl Convert for Host {{{newline}",
                "\tfn convert(value: Result<Option<u8>, bool>) -> Result<Option<u8>{newline}",
                "\t/* caf\u{e9} \u{1f980} */ bool> {{ value }}{newline}",
                "}}{newline}",
            ), newline = newline);
            assert_source_inspection_span(
                &request,
                &source,
                "bool",
                (5, 15),
                argument_start..argument_start + 4,
                "expected `,` after the nested method return type argument",
            );
            let valid = source.replace(
                &std::format!("Option<u8>{newline}"),
                &std::format!("Option<u8>,{newline}"),
            );
            assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(3));
            let unclosed = valid.replace("bool> { value }", "bool { value }");
            assert_source_inspection_span(
                &request,
                &unclosed,
                "",
                (7, 1),
                close_end..close_end,
                "missing closing delimiter",
            );
        }
    }

    #[test]
    fn source_inspection_reports_separator_after_nested_tuple_alias_type_argument() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, argument_start, close_end) in [("\n", 53, 62), ("\r\n", 54, 64)] {
            let source = std::format!(
                "pub type Pair = (Result<Option<u8>{newline}\t/* caf\u{e9} \u{1f980} */ bool>,);{newline}",
            );
            assert_source_inspection_span(
                &request,
                &source,
                "bool",
                (2, 15),
                argument_start..argument_start + 4,
                "expected `,` after the nested tuple alias type argument",
            );
            let valid = source.replace("Option<u8>", "Option<u8>,");
            assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(1));
            assert_source_inspection_span(
                &request,
                &valid.replace("bool>", "bool"),
                "",
                (3, 1),
                close_end..close_end,
                "missing closing delimiter",
            );
        }
    }

    #[test]
    fn source_inspection_reports_separator_after_nested_grouped_tuple_alias_type_argument() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, argument_start, grouped_end) in [("\n", 54, 65), ("\r\n", 55, 67)] {
            for (suffix, close_end) in [(">,),);", grouped_end), (">),);", grouped_end - 1)] {
                let source = std::format!(
                    "pub type Pair = ((Result<Option<u8>{newline}\t/* caf\u{e9} \u{1f980} */ bool{suffix}{newline}",
                );
                assert_source_inspection_span(
                    &request,
                    &source,
                    "bool",
                    (2, 15),
                    argument_start..argument_start + 4,
                    "expected `,` after the nested tuple alias type argument",
                );
                let valid = source.replace("Option<u8>", "Option<u8>,");
                assert_eq!(parse_inspected_source::<4, 1>(&request, &valid), Ok(1));
                assert_source_inspection_span(
                    &request,
                    &valid.replace("bool>", "bool"),
                    "",
                    (3, 1),
                    close_end..close_end,
                    "missing closing delimiter",
                );
            }
        }
    }

    #[test]
    fn source_inspection_reports_the_missing_tuple_alias_close() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let message = "expected `)` to close the tuple type alias";
        for (newline, at) in [("\n", 34), ("\r\n", 35)] {
            let prefix = std::format!("// caf\u{e9} \u{1f980}{newline}type Pair = (u8, u16");
            for (suffix, token) in [(";", ";"), ("];", "]")] {
                let source = std::format!("{prefix}{suffix}{newline}struct Following;{newline}");
                assert_source_inspection_span(&request, &source, token, (2, 21), at..at + 1, message);
            }
            let next = std::format!("{prefix}{newline}struct Following;{newline}");
            assert_source_inspection_span(&request, &next, "", (2, 21), at..at, message);
            assert_source_inspection_span(&request, &prefix, "", (2, 21), at..at, message);

            let valid = std::format!(
                "type Pair = ({newline}    u8,{newline}    ([u16; 2], u32),{newline});{newline}struct Following;"
            );
            assert_eq!(parse_inspected_source::<2, 1>(&request, &valid), Ok(2));
        }
    }

    #[test]
    fn source_inspection_reports_missing_tuple_alias_separator_between_primitives() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let message = "expected `,` after the tuple type element";
        for (newline, offset) in [("\n", 0), ("\r\n", 1)] {
            for (alias, token, column, start) in [
                ("type Pair = (u8 u16, u32);", "u16", 17, 30),
                ("type Pair = (u32, u8 bool);", "bool", 22, 35),
            ] {
                let source = std::format!("// caf\u{e9} \u{1f980}{newline}{alias}{newline}struct Following;");
                let start = start + offset;
                assert_source_inspection_span(
                    &request,
                    &source,
                    token,
                    (2, column),
                    start..start + token.len(),
                    message,
                );
            }

            let missing_close = std::format!("// caf\u{e9} \u{1f980}{newline}type Pair = (u8, u16;");
            assert_source_inspection_span(
                &request,
                &missing_close,
                ";",
                (2, 21),
                34 + offset..35 + offset,
                "expected `)` to close the tuple type alias",
            );

            for valid in [
                "type Single = (u8,);",
                "type Grouped = (u8);",
                "type Pair = (u8, u16,);",
                "type Pair = (fn(u8) -> u16, [u8; 2],);",
            ] {
                assert_eq!(parse_inspected_source::<1, 1>(&request, valid), Ok(1));
            }
            let nested = std::format!(
                "type Pair = ({newline}    u8,{newline}    ([u16; 2], u32),{newline});"
            );
            assert_eq!(parse_inspected_source::<1, 1>(&request, &nested), Ok(1));
        }
    }

    #[test]
    fn source_inspection_reports_missing_tuple_alias_separator_between_names() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let message = "expected `,` after the tuple type element";
        for (newline, offset) in [("\n", 0), ("\r\n", 3)] {
            let prefix = std::format!(
                "// caf\u{e9} \u{1f980}{newline}type Word = u8;{newline}type Wide = u16;{newline}"
            );
            for (alias, token, column, start) in [
                ("type Pair = (Word Wide, u32);", "Wide", 19, 65),
                ("type Pair = (u8, Wide Word);", "Word", 23, 69),
                ("type Pair = (u8 Word, Wide);", "Word", 17, 63),
            ] {
                let source = std::format!("{prefix}{alias}{newline}struct Following;");
                let start = start + offset;
                assert_source_inspection_span(
                    &request,
                    &source,
                    token,
                    (4, column),
                    start..start + token.len(),
                    message,
                );
            }

            let missing_close = std::format!("{prefix}type Pair = (Word, Wide;");
            assert_source_inspection_span(
                &request,
                &missing_close,
                ";",
                (4, 24),
                70 + offset..71 + offset,
                "expected `)` to close the tuple type alias",
            );

            for alias in [
                "type Pair = (Word, Wide,);",
                "type Pair = (Word, crate::Wide);",
                "type Pair = (fn(Word) -> Wide, [Word; 2]);",
            ] {
                let source = std::format!("{prefix}{alias}");
                assert_eq!(parse_inspected_source::<3, 1>(&request, &source), Ok(3));
            }
            let nested = std::format!(
                "{prefix}type Pair = ({newline}    Word,{newline}    (Wide, [Word; 2]),{newline});"
            );
            assert_eq!(parse_inspected_source::<3, 1>(&request, &nested), Ok(3));

            for source in [
                std::format!("{prefix}trait Marker {{}} type Pair = (Word, dyn Marker);"),
                std::format!("{prefix}type r#type = u8; type Pair = (r#type, Word,);"),
            ] {
                assert_eq!(parse_inspected_source::<4, 1>(&request, &source), Ok(4));
            }
        }
    }

    #[test]
    fn source_inspection_reports_missing_tuple_alias_separator_after_qualified_name() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let message = "expected `,` after the tuple type element";
        for (newline, offset) in [("\n", 0), ("\r\n", 3)] {
            let prefix = std::format!(
                "// caf\u{e9} \u{1f980}{newline}type Word = u8;{newline}type Wide = u16;{newline}"
            );
            for (alias, token, column, start) in [
                ("type Pair = (self::Word Wide,);", "Wide", 25, 71),
                ("type Pair = (Word crate::Wide,);", "crate::Wide", 19, 65),
                ("type Pair = (crate::Word self::Wide,);", "self::Wide", 26, 72),
            ] {
                let source = std::format!("{prefix}{alias}{newline}struct Following;");
                let start = start + offset;
                assert_source_inspection_span(
                    &request,
                    &source,
                    token,
                    (4, column),
                    start..start + token.len(),
                    message,
                );
            }

            let close = std::format!("{prefix}type Pair = (self::Word, crate::Wide;");
            assert_source_inspection_span(
                &request,
                &close,
                ";",
                (4, 37),
                83 + offset..84 + offset,
                "expected `)` to close the tuple type alias",
            );
            let multiline = std::format!(
                "{prefix}type Pair = ({newline}    self::Word,{newline}    crate::Wide,{newline});"
            );
            assert_eq!(parse_inspected_source::<3, 1>(&request, &multiline), Ok(3));
            for alias in [
                "type Pair = (self::Word,);",
                "type Pair = (crate::Word, (self::Wide, [Word; 2]),);",
            ] {
                let source = std::format!("{prefix}{alias}");
                assert_eq!(parse_inspected_source::<3, 1>(&request, &source), Ok(3));
            }
        }
    }

    #[test]
    fn source_inspection_distinguishes_missing_type_alias_target_from_missing_equals() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let target_message = "expected a type after `=` in the type alias";
        for (newline, equals_byte, target_byte, eof) in [("\n", 25, 27, 27), ("\r\n", 26, 28, 29)] {
            let prefix = std::format!("// caf\u{e9} \u{1f980}{newline}type Count");
            let source = std::format!("{prefix} = ;{newline}");
            assert_source_inspection_span(
                &request, &source, ";", (2, 14), target_byte..target_byte + 1, target_message,
            );
            let source = std::format!("{prefix} ={newline}");
            assert_source_inspection_span(
                &request, &source, "", (3, 1), eof..eof, target_message,
            );
            let source = std::format!("{prefix} u32;{newline}");
            assert_source_inspection_span(
                &request,
                &source,
                "u32",
                (2, 12),
                equals_byte..equals_byte + 3,
                "expected `=` after the type alias name",
            );
            let valid = std::format!("{prefix} = u32;{newline}");
            assert_eq!(parse_inspected_source::<1, 1>(&request, &valid), Ok(1));
        }
        assert_eq!(
            parse_inspected_source::<1, 1>(
                &request,
                "type Callback = for<'region> fn(&'region u8) -> &'region u16;",
            ),
            Ok(1),
        );
        assert_eq!(
            parse_inspected_source::<2, 1>(&request, "trait Marker<T> {} type Erased = dyn Marker<u8>;"),
            Ok(2),
        );
    }

    #[test]
    fn source_inspection_reports_unclosed_impl_parameters_before_trait_arguments() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        for (newline, start) in [("\n", 60), ("\r\n", 62)] {
            let inspect = |header| std::format!(
                "trait Identity<Input> {{ type Output; }}{newline}// caf\u{e9} \u{1f980}{newline}{header} for T {{ type Output = T; }}{newline}struct After;{newline}",
            );
            let missing_close = inspect("impl<T Identity<T>");
            assert_source_inspection_span(
                &request,
                &missing_close,
                "Identity",
                (3, 8),
                start..start + 8,
                "expected a comma or `>` after the impl generic parameter",
            );
            let missing_argument = inspect("impl<T> Identity<, T>");
            assert_source_inspection_span(
                &request,
                &missing_argument,
                ",",
                (3, 18),
                start + 10..start + 11,
                "source parsing failed",
            );
            let valid = inspect("impl<T> Identity<T>");
            assert_eq!(parse_inspected_source::<3, 1>(&request, &valid), Ok(3));
        }
    }

    #[test]
    fn source_inspection_distinguishes_missing_declaration_initializer_from_missing_semicolon() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let missing = "expected an initializer expression";
        for (newline, added_cr) in [("\n", 0), ("\r\n", 1)] {
            let inspect = |declaration| std::format!("// caf\u{e9} \u{1f980}{newline}{declaration}{newline}");
            for (declaration, token, line, column, start, end, message) in [
                ("const VALUE: u8 = ;", ";", 2, 19, 32 + added_cr, 33 + added_cr, missing),
                ("const VALUE: u8 =", "", 3, 1, 32 + 2 * added_cr, 32 + 2 * added_cr, missing),
                ("static VALUE: u8 = ;", ";", 2, 20, 33 + added_cr, 34 + added_cr, missing),
                ("trait Source { const VALUE: u8 = ; }", ";", 2, 34, 47 + added_cr, 48 + added_cr, missing),
                ("const VALUE: u8 = 1", "", 3, 1, 34 + 2 * added_cr, 34 + 2 * added_cr, "expected `;`"),
            ] {
                let source = inspect(declaration);
                assert_source_inspection_span(
                    &request, &source, token, (line, column), start..end, message,
                );
            }
            for declaration in [
                "const VALUE: u8 = 1;",
                "static VALUE: u8 = 1;",
                "trait Source { const VALUE: u8; }",
            ] {
                let source = inspect(declaration);
                assert_eq!(parse_inspected_source::<1, 1>(&request, &source), Ok(1));
            }
        }
    }

    #[test]
    fn source_inspection_rejects_missing_and_invalid_feature_arguments() {
        let prefix = ["input.rs", "--target-os", "linux"];
        for suffix in [&[][..], &["--features", "--emit"][..], &["--features", ""][..]] {
            let arguments: std::vec::Vec<_> =
                prefix.into_iter().chain(suffix.iter().copied()).map(Text::from).collect();
            let mut names = [""; SourceFeatures::MAX_NAMES];
            assert!(parse_source_inspection(&arguments, &mut names).is_err());
        }

        let mut arguments: std::vec::Vec<_> = prefix.into_iter().map(Text::from).collect();
        arguments.push(Text::from("--features"));
        arguments.extend((0..SourceFeatures::MAX_NAMES).map(|_| Text::from("trace")));
        let mut names = [""; SourceFeatures::MAX_NAMES];
        assert!(parse_source_inspection(&arguments, &mut names).is_ok());

        arguments.push(Text::from("extra"));
        let mut names = [""; SourceFeatures::MAX_NAMES];
        let Err(error) = parse_source_inspection(&arguments, &mut names) else {
            panic!("expected excess feature names to be rejected");
        };
        assert_eq!(error.as_str(), "source inspection allows at most 64 feature names");
    }

    #[test]
    fn source_inspection_reports_missing_function_body_at_eof() {
        let complete = "// caf\u{e9}\r\n/* \u{03bb} */ fn ready() {}";
        let incomplete = complete.strip_suffix(" {}").unwrap();
        let inspect = |source| {
            inspect_source_item_count::<1, 1>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };

        assert_eq!(inspect(complete).unwrap(), 1);
        assert_eq!(
            inspect(incomplete).unwrap_err().as_str(),
            "example.rs:2:19: expected `{` to start the function body at bytes 29..29",
        );
    }

    #[test]
    fn source_inspection_distinguishes_generic_parameter_comma_and_name() {
        let request = SourceInspection {
            input: "library.rs",
            target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
            features: SourceFeatures::new(&[]).unwrap(),
        };
        let separator = "expected a comma between function generic parameters";
        for (newline, added_cr) in [("\n", 0), ("\r\n", 1)] {
            let inspect = |declaration| std::format!("// caf\u{e9} \u{1f980}{newline}{declaration}{newline}");
            for (declaration, token, column, start, end, message) in [
                (
                    "fn inspect<const N: usize const M: usize>() {}",
                    "const", 27, 40, 45, separator,
                ),
                (
                    "fn inspect<'a 'b, const N: usize>() {}",
                    "'b", 15, 28, 30, separator,
                ),
                (
                    "fn inspect<const : usize>() {}",
                    ":", 18, 31, 32, "expected an identifier",
                ),
                (
                    "trait Width<T, U> {} trait Supported: Width<u8,, u16> {}",
                    ",", 48, 61, 62, "source parsing failed",
                ),
            ] {
                let source = inspect(declaration);
                assert_source_inspection_span(
                    &request, &source, token, (2, column), start + added_cr..end + added_cr, message,
                );
            }
            assert_eq!(
                parse_inspected_source::<1, 1>(
                    &request, &inspect("fn inspect<'a, 'b, const N: usize, const M: usize,>() {}"),
                ),
                Ok(1),
            );
            assert_eq!(
                parse_inspected_source::<2, 1>(
                    &request, &inspect("trait Width<T, U> {} trait Supported: Width<u8, u16> {}"),
                ),
                Ok(2),
            );
        }
    }

    #[test]
    fn source_inspection_reports_missing_parameter_list_parentheses() {
        let inspect = |source| {
            inspect_source_item_count::<1, 1>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        assert_eq!(
            inspect("// caf\u{e9}\r\n/* \u{03bb} */ fn ready(_value: u8) {}").unwrap(),
            1
        );
        assert_eq!(
            inspect("// caf\u{e9}\r\n/* \u{03bb} */ fn ready {}").unwrap_err().as_str(),
            "example.rs:2:18: expected `(` to start the function parameter list at bytes 28..29",
        );
        assert_eq!(
            inspect("// caf\u{e9}\r\n/* \u{03bb} */ fn ready(").unwrap_err().as_str(),
            "example.rs:2:18: expected `)` to close the function parameter list at bytes 28..28",
        );
    }

    #[test]
    fn source_inspection_distinguishes_incomplete_return_signatures() {
        let inspect = |source: &str| {
            inspect_source_item_count::<1, 1>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ fn sample() -> ";
        let valid = std::format!("{prefix}(u8, u8) {{ (1, 2) }}\t \r\n");
        assert_eq!(inspect(&valid).unwrap(), 1);
        for (suffix, expected) in [
            (
                "{}",
                "example.rs:2:24: expected a return type after `->` at bytes 34..35",
            ),
            (
                "where u8: Gate {}",
                "example.rs:2:24: expected a return type after `->` at bytes 34..39",
            ),
            (
                "\t\r\n ",
                "example.rs:3:2: expected a return type after `->` at bytes 38..38",
            ),
            (
                "u8\t\r\n ",
                "example.rs:3:2: expected `{` to start the function body at bytes 40..40",
            ),
            (
                "(u8, u8)\t\r\n ",
                "example.rs:3:2: expected `{` to start the function body at bytes 46..46",
            ),
            (
                "(u8, u8\r\n",
                "example.rs:3:1: missing closing delimiter at bytes 43..43",
            ),
        ] {
            let source = std::format!("{prefix}{suffix}");
            assert_eq!(inspect(&source).unwrap_err().as_str(), expected);
        }
    }

    #[test]
    fn source_inspection_reports_missing_function_and_trait_names() {
        let inspect = |source: &str| {
            inspect_source_item_count::<1, 1>(
                SourceInspection {
                    input: "example.rs",
                    target: TargetLayout::hosted_x86_64(HostedTargetOs::Linux),
                    features: SourceFeatures::new(&[]).unwrap(),
                },
                source,
            )
        };
        let prefix = "// caf\u{e9}\r\n/* \u{03bb} */ ";
        for declaration in ["fn r#match() {}", "pub trait r#type {}"] {
            let source = std::format!("{prefix}{declaration}");
            assert_eq!(inspect(&source).unwrap(), 1);
        }
        for (declaration, expected) in [
            (
                "fn () {}",
                "example.rs:2:12: expected a name after `fn` at bytes 22..23",
            ),
            (
                "fn ",
                "example.rs:2:12: expected a name after `fn` at bytes 22..22",
            ),
            (
                "trait {}",
                "example.rs:2:15: expected a name after `trait` at bytes 25..26",
            ),
            (
                "trait ",
                "example.rs:2:15: expected a name after `trait` at bytes 25..25",
            ),
            (
                "fn loop() {}",
                "example.rs:2:12: expected an identifier at bytes 22..26",
            ),
            (
                "trait enum {}",
                "example.rs:2:15: expected an identifier at bytes 25..29",
            ),
        ] {
            let source = std::format!("{prefix}{declaration}");
            assert_eq!(inspect(&source).unwrap_err().as_str(), expected);
        }
    }

    #[test]
    fn formats_aggregate_errors_with_file_line_column_and_action() {
        let source = "// Café\r\n/* é */ pub enum Color { Red(u8) }";
        let span = mrml_rustc::Parser::new(source)
            .parse_module::<2, 2>()
            .unwrap_err();
        let error = format_compile_error(
            "colors.rs",
            source,
            CompileError {
                kind: CompileErrorKind::Parse(span.kind),
                span: Some(span.span),
            },
        );
        assert!(
            error
                .as_str()
                .starts_with("colors.rs:2:13: the experimental MRML compiler supports non-generic enums with unit variants")
        );
        assert!(error.as_str().contains("Use the upstream Rust compiler"));
        assert!(error.as_str().ends_with("at bytes 23..33"));
    }

    #[test]
    fn formats_incomplete_source_with_utf8_columns_and_crlf_lines() {
        for (source, expected) in [
            (
                "// caf\u{e9}\r\n/* \u{3bb} */ /** unfinished",
                "input.rs:2:9: unterminated block comment: expected a closing `*/` at bytes 19..33",
            ),
            (
                "fn f() {\r\n    /* \u{3bb} */ (] }",
                "input.rs:2:14: unexpected closing delimiter at bytes 24..25",
            ),
            (
                "fn f() {\r\n    /* \u{3bb} */",
                "input.rs:2:12: missing closing delimiter at bytes 22..22",
            ),
        ] {
            let parsed = mrml_rustc::Parser::new(source)
                .parse_module::<2, 2>()
                .unwrap_err();
            let diagnostic = format_compile_error(
                "input.rs",
                source,
                CompileError {
                    kind: CompileErrorKind::Parse(parsed.kind),
                    span: Some(parsed.span),
                },
            );
            assert_eq!(diagnostic.as_str(), expected);
        }
    }

    #[test]
    fn formats_semantic_errors_with_utf8_columns_and_crlf_lines() {
        let source = "// caf\u{e9}\r\n\r\n/* \u{3bb} */ const VALUE: u16 = true;";
        let error = compile_source_function_with_options::<512, 128, 2, 1, 2, 8>(
            source,
            "probe",
            ObjectFormat::Coff,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap_err();
        assert!(matches!(error.kind, CompileErrorKind::Semantic(_)));
        let diagnostic = format_compile_error("constants.rs", source, error);
        assert!(diagnostic.as_str().starts_with(
            "constants.rs:3:28: constant result must match the declared integer type."
        ));
        assert!(diagnostic.as_str().ends_with("at bytes 40..44"));
    }

    #[test]
    fn locates_an_unknown_qualified_trait_in_an_implementation() {
        let source = concat!(
            "trait Known {}\r\n",
            "/* \u{3bb} */ impl crate::Missing for u8 {}\r\n",
            "#[unsafe(no_mangle)] pub extern \"C\" fn probe() -> i32 { 42 }",
        );
        let error = compile_source_function_with_options::<512, 128, 4, 1, 1, 8>(
            source,
            "probe",
            ObjectFormat::Coff,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap_err();
        let diagnostic = format_compile_error("traits.rs", source, error);
        assert_eq!(
            diagnostic.as_str(),
            "traits.rs:2:14: unknown trait in implementation at bytes 30..44",
        );
    }

    #[test]
    fn parses_only_supported_object_formats() {
        assert_eq!(
            parse_emit_kind("elf64").unwrap(),
            EmitKind::Object(ObjectFormat::Elf64)
        );
        assert_eq!(
            parse_emit_kind("coff").unwrap(),
            EmitKind::Object(ObjectFormat::Coff)
        );
        assert_eq!(parse_emit_kind("pe").unwrap(), EmitKind::Pe);
        assert_eq!(
            parse_emit_kind("elf-executable").unwrap(),
            EmitKind::ElfExecutable
        );
        assert!(parse_emit_kind("exe").is_err());
    }

    #[test]
    fn parses_rustc_style_overflow_check_options() {
        assert_eq!(
            parse_codegen_options("overflow-checks=yes").unwrap(),
            CodegenOptions::CHECKED
        );
        assert_eq!(
            parse_codegen_options("overflow-checks=no").unwrap(),
            CodegenOptions::WRAPPING
        );
        assert!(parse_codegen_options("overflow-checks=maybe").is_err());
    }

    #[test]
    fn contextualizes_bounded_coff_weak_alias_relocations() {
        let relocations = [
            LinkRelocation {
                offset: 0,
                target: LinkRelocationTarget::Symbol("getpid"),
                addend: -4,
            },
            LinkRelocation {
                offset: 4,
                target: LinkRelocationTarget::PeAbsoluteAddress(PeImageRelativeTarget::Symbol(
                    "getpid",
                )),
                addend: 0,
            },
        ];
        let input = LinkInput {
            symbol: "entry",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &relocations,
        };
        let aliases = [CoffWeakAlias {
            alias: "getpid",
            fallback: "_getpid",
        }];
        let mut arenas = relocation_arenas(1).unwrap();
        let contextual = contextualize_coff_weak_aliases(&[input], &aliases, &mut arenas).unwrap();
        assert_eq!(
            contextual[0].relocations,
            &[
                LinkRelocation {
                    offset: 0,
                    target: LinkRelocationTarget::Symbol("_getpid"),
                    addend: -4,
                },
                LinkRelocation {
                    offset: 4,
                    target: LinkRelocationTarget::PeAbsoluteAddress(PeImageRelativeTarget::Symbol(
                        "_getpid"
                    ),),
                    addend: 0,
                },
            ]
        );

        let strong = LinkInput {
            symbol: "getpid",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let mut strong_arenas = relocation_arenas(2).unwrap();
        let strong_contextual =
            contextualize_coff_weak_aliases(&[input, strong], &aliases, &mut strong_arenas)
                .unwrap();
        assert_eq!(strong_contextual[0].relocations, &relocations);
    }

    #[test]
    fn materializes_thin_members_as_valid_bounded_archive_members() {
        let mut archive = Vector::with_capacity(256).unwrap();
        archive.try_extend_from_slice(b"!<arch>\n").unwrap();
        append_materialized_archive_member(&mut archive, "objects/helper.o", b"object").unwrap();
        let decoded = decode_unix_archive(&archive).unwrap();
        assert_eq!(decoded.members().len(), 1);
        assert_eq!(decoded.members()[0].name, "objects/helper.o");
        assert_eq!(decoded.members()[0].bytes, b"object");
        assert!(!decoded.members()[0].external);
    }

    #[test]
    fn accounts_for_thin_member_headers_names_and_alignment() {
        assert_eq!(
            checked_materialized_archive_size(8, 60 + 1 + 4 + 1),
            Some(74)
        );
        assert_eq!(
            checked_materialized_archive_size(MAX_ARCHIVE_BYTES - 66, 66),
            Some(MAX_ARCHIVE_BYTES)
        );
    }

    #[test]
    fn excludes_validated_short_imports_from_coff_data_metadata() {
        let import = short_import_object();
        assert!(x86_64_coff_short_import(&import).unwrap().is_some());
        assert_eq!(writable_fragment_count(&[&import]).unwrap(), 0);

        let mut archive = Vector::with_capacity(1024).unwrap();
        archive.try_extend_from_slice(b"!<arch>\n").unwrap();
        let mut index = std::vec![0, 0, 0, 1, 0, 0, 0, 0];
        index.extend_from_slice(b"__imp_WaitOnAddress\0");
        let member_offset = u32::try_from(8 + 60 + index.len()).unwrap();
        index[4..8].copy_from_slice(&member_offset.to_be_bytes());
        append_archive_member(&mut archive, "/", &index);
        append_archive_member(&mut archive, "import.o/", &import);
        let archives = [archive];
        let refs = link_object_refs(&archives, ObjectFormat::Coff, "__imp_WaitOnAddress").unwrap();
        assert_eq!(&refs.import_alias[..], &[Some("__imp_WaitOnAddress")]);

        let mut data_import = short_import_object();
        data_import[18..20].copy_from_slice(&5u16.to_le_bytes());
        let mut data_archive = Vector::with_capacity(1024).unwrap();
        data_archive.try_extend_from_slice(b"!<arch>\n").unwrap();
        append_archive_member(&mut data_archive, "/", &index);
        append_archive_member(&mut data_archive, "import.o/", &data_import);
        let data_archives = [data_archive];
        let data_refs =
            link_object_refs(&data_archives, ObjectFormat::Coff, "__imp_WaitOnAddress").unwrap();
        let mut relocations = relocation_arenas(1).unwrap();
        let mut definitions = definition_arenas(1).unwrap();
        let decoded = decode_link_inputs(
            &data_refs.bytes,
            &data_refs.archive_group,
            &data_refs.archive_member,
            &data_refs.import_alias,
            ObjectFormat::Coff,
            &mut relocations,
            &mut definitions,
        )
        .unwrap();
        assert_eq!(decoded.inputs.len(), 1);
        assert_eq!(decoded.inputs[0].symbol, "__imp_WaitOnAddress");
        assert_eq!(
            decoded.inputs[0].symbol_target,
            LinkDefinitionTarget::PeImportAddress
        );
        assert!(decoded.inputs[0].text.is_empty());
        assert!(matches!(
            decoded.inputs[0].relocations,
            [LinkRelocation {
                target: LinkRelocationTarget::PeImportMetadata {
                    library: "api-ms-win-core-synch-l1-2-0.dll",
                    symbol: "WaitOnAddress",
                    target: PeImportTarget::Name {
                        symbol: "WaitOnAddress",
                        hint: 0,
                    },
                },
                ..
            }]
        ));
    }

    #[test]
    fn bounds_selected_payload_with_per_input_alignment_headroom() {
        let inputs = [
            LinkInput {
                symbol: "a",
                symbol_target: LinkDefinitionTarget::Text(0),
                additional_definitions: &[],
                text: &[0; 3],
                readonly_data: &[0; 5],
                relocations: &[],
            },
            LinkInput {
                symbol: "b",
                symbol_target: LinkDefinitionTarget::Text(0),
                additional_definitions: &[],
                text: &[0; 7],
                readonly_data: &[],
                relocations: &[],
            },
        ];
        assert_eq!(
            selected_payload_bound(&inputs, &[], &[]).unwrap(),
            4096 + 3 + 5 + 7 + 64
        );
    }

    #[test]
    fn selects_bounded_pe_capacity_tiers_at_exact_boundaries() {
        let cases = [
            (0, PeCapacityTier::Tiny),
            (16 * 1024, PeCapacityTier::Tiny),
            (16 * 1024 + 1, PeCapacityTier::Small),
            (256 * 1024, PeCapacityTier::Small),
            (256 * 1024 + 1, PeCapacityTier::Medium),
            (512 * 1024, PeCapacityTier::Medium),
            (512 * 1024 + 1, PeCapacityTier::Large),
            (768 * 1024, PeCapacityTier::Large),
            (768 * 1024 + 1, PeCapacityTier::Maximum),
            (1024 * 1024, PeCapacityTier::Maximum),
        ];

        for (payload, expected) in cases {
            assert_eq!(pe_capacity_tier(payload), expected);
        }
    }

    #[test]
    fn contextualizes_unresolved_pe_code_targets_by_typed_layout() {
        let relocation = [LinkRelocation {
            offset: 0,
            target: LinkRelocationTarget::Symbol("marker"),
            addend: -4,
        }];
        let input = LinkInput {
            symbol: "entry",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0; 4],
            readonly_data: &[],
            relocations: &relocation,
        };
        let writable = [PeWritableData {
            symbol: "marker",
            identity: None,
            kind: PeDataKind::Writable,
            selection: mrml_rustc::PeWritableComdatSelection::NoDuplicates,
            initialized: &[0],
            zeroed_size: 0,
            relocations: &[],
        }];
        let mut arenas = relocation_arenas(1).unwrap();
        let contextual =
            contextualize_pe_writable_relocations(&[input], &writable, &mut arenas).unwrap();
        assert_eq!(
            contextual[0].relocations[0].target,
            LinkRelocationTarget::PeWritableSymbol("marker")
        );

        let image_relative_relocation = [LinkRelocation {
            target: LinkRelocationTarget::PeImageRelative(PeImageRelativeTarget::Symbol("marker")),
            ..relocation[0]
        }];
        let image_relative_input = LinkInput {
            relocations: &image_relative_relocation,
            ..input
        };
        let mut image_relative_arenas = relocation_arenas(1).unwrap();
        let image_relative_contextual = contextualize_pe_writable_relocations(
            &[image_relative_input],
            &writable,
            &mut image_relative_arenas,
        )
        .unwrap();
        assert_eq!(
            image_relative_contextual[0].relocations[0].target,
            LinkRelocationTarget::PeImageRelative(PeImageRelativeTarget::WritableSymbol("marker",))
        );

        let absolute_relocation = [LinkRelocation {
            target: LinkRelocationTarget::PeAbsoluteAddress(PeImageRelativeTarget::Symbol(
                "marker",
            )),
            ..relocation[0]
        }];
        let absolute_input = LinkInput {
            relocations: &absolute_relocation,
            ..input
        };
        let mut absolute_arenas = relocation_arenas(1).unwrap();
        let absolute_contextual = contextualize_pe_writable_relocations(
            &[absolute_input],
            &writable,
            &mut absolute_arenas,
        )
        .unwrap();
        assert_eq!(
            absolute_contextual[0].relocations[0].target,
            LinkRelocationTarget::PeAbsoluteAddress(PeImageRelativeTarget::WritableSymbol(
                "marker",
            ))
        );

        let definition = [LinkDefinition {
            symbol: "marker",
            target: LinkDefinitionTarget::Text(0),
        }];
        let defined = LinkInput {
            additional_definitions: &definition,
            ..input
        };
        let mut defined_arenas = relocation_arenas(1).unwrap();
        let defined_contextual =
            contextualize_pe_writable_relocations(&[defined], &writable, &mut defined_arenas)
                .unwrap();
        assert_eq!(
            defined_contextual[0].relocations[0].target,
            LinkRelocationTarget::Symbol("marker")
        );

        let typed_identity = CoffSectionIdentity::new(7, 3).unwrap();
        let typed_definition = [LinkDefinition {
            symbol: "marker",
            target: LinkDefinitionTarget::CoffTextSection {
                identity: typed_identity,
                offset: 1,
            },
        }];
        let typed = LinkInput {
            additional_definitions: &typed_definition,
            ..input
        };
        let mut typed_arenas = relocation_arenas(1).unwrap();
        let typed_contextual =
            contextualize_pe_writable_relocations(&[typed], &[], &mut typed_arenas).unwrap();
        assert_eq!(
            typed_contextual[0].relocations[0].target,
            LinkRelocationTarget::CoffSection {
                identity: typed_identity,
                offset: 1,
            }
        );
        let typed_image_relative = LinkInput {
            additional_definitions: &typed_definition,
            ..image_relative_input
        };
        let mut typed_image_arenas = relocation_arenas(1).unwrap();
        let typed_image_contextual = contextualize_pe_writable_relocations(
            &[typed_image_relative],
            &[],
            &mut typed_image_arenas,
        )
        .unwrap();
        assert_eq!(
            typed_image_contextual[0].relocations[0].target,
            LinkRelocationTarget::PeImageRelative(PeImageRelativeTarget::CoffSection {
                identity: typed_identity,
                offset: 1,
            })
        );

        let conflicting_identity = CoffSectionIdentity::new(8, 4).unwrap();
        let conflicting_definition = [LinkDefinition {
            symbol: "marker",
            target: LinkDefinitionTarget::CoffTextSection {
                identity: conflicting_identity,
                offset: 0,
            },
        }];
        let conflicting = LinkInput {
            symbol: ".text$conflicting_marker",
            symbol_target: LinkDefinitionTarget::CoffTextSection {
                identity: conflicting_identity,
                offset: 0,
            },
            additional_definitions: &conflicting_definition,
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let mut ambiguous_arenas = relocation_arenas(2).unwrap();
        let ambiguous_contextual = contextualize_pe_writable_relocations(
            &[typed, conflicting],
            &writable,
            &mut ambiguous_arenas,
        )
        .unwrap();
        assert_eq!(
            ambiguous_contextual[0].relocations[0].target,
            LinkRelocationTarget::Symbol("marker")
        );

        let global_and_typed_definitions = [definition[0], typed_definition[0]];
        let global_and_typed = LinkInput {
            additional_definitions: &global_and_typed_definitions,
            ..input
        };
        let mut global_and_typed_arenas = relocation_arenas(1).unwrap();
        let global_and_typed_contextual = contextualize_pe_writable_relocations(
            &[global_and_typed],
            &[],
            &mut global_and_typed_arenas,
        )
        .unwrap();
        assert_eq!(
            global_and_typed_contextual[0].relocations[0].target,
            LinkRelocationTarget::Symbol("marker")
        );

        let import_definition = [LinkDefinition {
            symbol: "__imp_WaitOnAddress",
            target: LinkDefinitionTarget::PeImportAddress,
        }];
        let import_relocation = [LinkRelocation {
            offset: 2,
            target: LinkRelocationTarget::PeImportAddress {
                library: "api-ms-win-core-synch-l1-2-0.dll",
                target: PeImportTarget::Name {
                    symbol: "WaitOnAddress",
                    hint: 0,
                },
            },
            addend: -4,
        }];
        let import = LinkInput {
            symbol: "WaitOnAddress",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &import_definition,
            text: &[0xff, 0x25, 0, 0, 0, 0],
            readonly_data: &[],
            relocations: &import_relocation,
        };
        let alias_relocation = [LinkRelocation {
            offset: 0,
            target: LinkRelocationTarget::Symbol("__imp_WaitOnAddress"),
            addend: -4,
        }];
        let alias_user = LinkInput {
            relocations: &alias_relocation,
            ..input
        };
        let mut import_arenas = relocation_arenas(2).unwrap();
        let import_contextual =
            contextualize_pe_writable_relocations(&[alias_user, import], &[], &mut import_arenas)
                .unwrap();
        assert_eq!(
            import_contextual[0].relocations[0].target,
            LinkRelocationTarget::PeImportAddress {
                library: "api-ms-win-core-synch-l1-2-0.dll",
                target: PeImportTarget::Name {
                    symbol: "WaitOnAddress",
                    hint: 0,
                },
            }
        );

        let image_relative_alias_relocation = [LinkRelocation {
            target: LinkRelocationTarget::PeImageRelative(PeImageRelativeTarget::Symbol(
                "__imp_WaitOnAddress",
            )),
            ..alias_relocation[0]
        }];
        let image_relative_alias_user = LinkInput {
            relocations: &image_relative_alias_relocation,
            ..input
        };
        let mut image_relative_import_arenas = relocation_arenas(2).unwrap();
        let image_relative_import_contextual = contextualize_pe_writable_relocations(
            &[image_relative_alias_user, import],
            &[],
            &mut image_relative_import_arenas,
        )
        .unwrap();
        assert_eq!(
            image_relative_import_contextual[0].relocations[0].target,
            LinkRelocationTarget::PeImageRelative(PeImageRelativeTarget::ImportAddress {
                library: "api-ms-win-core-synch-l1-2-0.dll",
                target: PeImportTarget::Name {
                    symbol: "WaitOnAddress",
                    hint: 0,
                },
            })
        );

        let data_metadata = [LinkRelocation {
            offset: 0,
            target: LinkRelocationTarget::PeImportMetadata {
                library: "api-ms-win-core-synch-l1-2-0.dll",
                symbol: "DATA",
                target: PeImportTarget::Name {
                    symbol: "DATA",
                    hint: 0,
                },
            },
            addend: 0,
        }];
        let data_import = LinkInput {
            symbol: "__imp_DATA",
            symbol_target: LinkDefinitionTarget::PeImportAddress,
            additional_definitions: &[],
            text: &[],
            readonly_data: &[],
            relocations: &data_metadata,
        };
        let data_alias_relocation = [LinkRelocation {
            offset: 0,
            target: LinkRelocationTarget::Symbol("__imp_DATA"),
            addend: -4,
        }];
        let data_alias_user = LinkInput {
            relocations: &data_alias_relocation,
            ..input
        };
        let mut data_import_arenas = relocation_arenas(2).unwrap();
        let data_import_contextual = contextualize_pe_writable_relocations(
            &[data_alias_user, data_import],
            &[],
            &mut data_import_arenas,
        )
        .unwrap();
        assert_eq!(
            data_import_contextual[0].relocations[0].target,
            LinkRelocationTarget::PeImportAddress {
                library: "api-ms-win-core-synch-l1-2-0.dll",
                target: PeImportTarget::Name {
                    symbol: "DATA",
                    hint: 0,
                },
            }
        );
        let ordinal_metadata = [LinkRelocation {
            target: LinkRelocationTarget::PeImportMetadata {
                library: "api-ms-win-core-synch-l1-2-0.dll",
                symbol: "ORDINAL",
                target: PeImportTarget::Ordinal(7),
            },
            ..data_metadata[0]
        }];
        let ordinal_import = LinkInput {
            symbol: "__imp_ORDINAL",
            relocations: &ordinal_metadata,
            ..data_import
        };
        let ordinal_alias_relocation = [LinkRelocation {
            target: LinkRelocationTarget::Symbol("__imp_ORDINAL"),
            ..data_alias_relocation[0]
        }];
        let ordinal_alias_user = LinkInput {
            relocations: &ordinal_alias_relocation,
            ..input
        };
        let mut ordinal_import_arenas = relocation_arenas(2).unwrap();
        let ordinal_contextual = contextualize_pe_writable_relocations(
            &[ordinal_alias_user, ordinal_import],
            &[],
            &mut ordinal_import_arenas,
        )
        .unwrap();
        assert_eq!(
            ordinal_contextual[0].relocations[0].target,
            LinkRelocationTarget::PeImportAddress {
                library: "api-ms-win-core-synch-l1-2-0.dll",
                target: PeImportTarget::Ordinal(7),
            }
        );

        let readonly_identity = CoffSectionIdentity::new(14, 3).unwrap();
        let readonly_definition = LinkInput {
            symbol: "__guard_dispatch_icall_fptr",
            symbol_target: LinkDefinitionTarget::CoffSection {
                identity: readonly_identity,
                offset: 8,
            },
            additional_definitions: &[],
            text: &[],
            readonly_data: &[0; 16],
            relocations: &[],
        };
        let guard_relocation = [LinkRelocation {
            offset: 0,
            target: LinkRelocationTarget::Symbol("__guard_dispatch_icall_fptr"),
            addend: -4,
        }];
        let guard_user = LinkInput {
            relocations: &guard_relocation,
            ..input
        };
        let mut guard_arenas = relocation_arenas(2).unwrap();
        let guard_contextual = contextualize_pe_writable_relocations(
            &[guard_user, readonly_definition],
            &[],
            &mut guard_arenas,
        )
        .unwrap();
        assert_eq!(
            guard_contextual[0].relocations[0].target,
            LinkRelocationTarget::CoffSection {
                identity: readonly_identity,
                offset: 8,
            }
        );
    }

    #[test]
    fn selects_leftmost_text_comdat_any_and_rejects_other_duplicates() {
        let first = LinkInput {
            symbol: "entry",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0x2a],
            readonly_data: &[],
            relocations: &[],
        };
        let second = LinkInput {
            text: &[0x63],
            ..first
        };
        let any = [CoffTextComdatSelection::Any; 2];
        let selected =
            selected_link_inputs(&[first, second], &[0, 0], &[0, 0], &[0, 1], &any, "entry")
                .unwrap();
        assert_eq!(selected.inputs.len(), 1);
        assert_eq!(selected.inputs[0].text, &[0x2a]);

        let strict = [
            CoffTextComdatSelection::Any,
            CoffTextComdatSelection::NoDuplicates,
        ];
        assert!(
            selected_link_inputs(
                &[first, second],
                &[0, 0],
                &[0, 0],
                &[0, 1],
                &strict,
                "entry",
            )
            .is_err()
        );

        let same_size = [CoffTextComdatSelection::SameSize; 2];
        let selected = selected_link_inputs(
            &[first, second],
            &[0, 0],
            &[0, 0],
            &[0, 1],
            &same_size,
            "entry",
        )
        .unwrap();
        assert_eq!(selected.inputs[0].text, &[0x2a]);
        let longer = LinkInput {
            text: &[0x63, 0xc3],
            ..first
        };
        assert!(
            selected_link_inputs(
                &[first, longer],
                &[0, 0],
                &[0, 0],
                &[0, 1],
                &same_size,
                "entry",
            )
            .is_err()
        );

        let exact = [CoffTextComdatSelection::ExactMatch; 2];
        assert!(
            selected_link_inputs(&[first, second], &[0, 0], &[0, 0], &[0, 1], &exact, "entry",)
                .is_err()
        );
        let same_section = LinkInput {
            readonly_data: &[0x99],
            ..first
        };
        let selected = selected_link_inputs(
            &[first, same_section],
            &[0, 0],
            &[0, 0],
            &[0, 1],
            &exact,
            "entry",
        )
        .unwrap();
        assert_eq!(selected.inputs.len(), 1);

        let largest = [CoffTextComdatSelection::Largest; 2];
        let selected = selected_link_inputs(
            &[first, longer],
            &[0, 0],
            &[0, 0],
            &[3, 7],
            &largest,
            "entry",
        )
        .unwrap();
        assert_eq!(selected.inputs[0].text, &[0x63, 0xc3]);
        assert_eq!(selected.source_object[0], 7);

        let any_largest = [
            CoffTextComdatSelection::Any,
            CoffTextComdatSelection::Largest,
        ];
        let selected = selected_link_inputs(
            &[first, longer],
            &[0, 0],
            &[0, 0],
            &[3, 7],
            &any_largest,
            "entry",
        )
        .unwrap();
        assert_eq!(selected.inputs[0].text, &[0x63, 0xc3]);
        assert_eq!(selected.source_object[0], 7);

        let largest_any = [
            CoffTextComdatSelection::Largest,
            CoffTextComdatSelection::Any,
        ];
        let selected = selected_link_inputs(
            &[longer, first],
            &[0, 0],
            &[0, 0],
            &[7, 3],
            &largest_any,
            "entry",
        )
        .unwrap();
        assert_eq!(selected.inputs[0].text, &[0x63, 0xc3]);
        assert_eq!(selected.source_object[0], 7);
    }

    #[test]
    fn selects_readonly_comdat_winners_by_payload_and_rebinds_origin() {
        let first = LinkInput {
            symbol: "literal",
            symbol_target: LinkDefinitionTarget::ReadonlyData(0),
            additional_definitions: &[],
            text: &[],
            readonly_data: b"A",
            relocations: &[],
        };
        let second = LinkInput {
            readonly_data: b"BB",
            ..first
        };
        let any = [CoffTextComdatSelection::Any; 2];
        let selected =
            selected_link_inputs(&[first, second], &[0, 0], &[0, 0], &[3, 7], &any, "literal")
                .unwrap();
        assert_eq!(selected.inputs.len(), 1);
        assert_eq!(selected.inputs[0].readonly_data, b"A");
        assert_eq!(selected.source_object[0], 3);

        let largest = [CoffTextComdatSelection::Largest; 2];
        let selected = selected_link_inputs(
            &[first, second],
            &[0, 0],
            &[0, 0],
            &[3, 7],
            &largest,
            "literal",
        )
        .unwrap();
        assert_eq!(selected.inputs[0].readonly_data, b"BB");
        assert_eq!(selected.source_object[0], 7);

        let same_size = [CoffTextComdatSelection::SameSize; 2];
        assert!(
            selected_link_inputs(
                &[first, second],
                &[0, 0],
                &[0, 0],
                &[3, 7],
                &same_size,
                "literal",
            )
            .is_err()
        );
        let exact = [CoffTextComdatSelection::ExactMatch; 2];
        assert!(
            selected_link_inputs(
                &[first, second],
                &[0, 0],
                &[0, 0],
                &[3, 7],
                &exact,
                "literal",
            )
            .is_err()
        );

        let entry_relocations = [LinkRelocation {
            offset: 0,
            target: LinkRelocationTarget::Symbol("literal"),
            addend: -4,
        }];
        let entry = LinkInput {
            symbol: "entry",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0; 4],
            readonly_data: &[],
            relocations: &entry_relocations,
        };
        let policies = [
            CoffTextComdatSelection::None,
            CoffTextComdatSelection::Any,
            CoffTextComdatSelection::Any,
        ];
        let selected = selected_link_inputs(
            &[entry, first, second],
            &[0, 0, 0],
            &[0, 0, 0],
            &[1, 3, 7],
            &policies,
            "entry",
        )
        .unwrap();
        assert_eq!(selected.inputs.len(), 2);
        let linked = mrml_rustc::link_x86_64_static::<64>(&selected.inputs, "entry").unwrap();
        assert_eq!(
            i32::from_le_bytes(linked.bytes()[..4].try_into().unwrap()),
            12
        );
        assert_eq!(linked.bytes()[16], b'A');
    }

    #[test]
    fn rebinds_readonly_comdat_losers_to_exact_selected_sections() {
        let winner_identity = CoffSectionIdentity::new(3, 7).unwrap();
        let loser_identity = CoffSectionIdentity::new(5, 11).unwrap();
        let winner_definitions = [LinkDefinition {
            symbol: ".text$shared",
            target: LinkDefinitionTarget::CoffTextSection {
                identity: winner_identity,
                offset: 0,
            },
        }];
        let loser_definitions = [LinkDefinition {
            symbol: ".text$shared",
            target: LinkDefinitionTarget::CoffTextSection {
                identity: loser_identity,
                offset: 0,
            },
        }];
        let winner = LinkInput {
            symbol: "shared",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &winner_definitions,
            text: &[0x90, 0x90, 0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let loser = LinkInput {
            additional_definitions: &loser_definitions,
            text: &[0xcc, 0xc3],
            ..winner
        };
        let selected = selected_link_inputs(
            &[winner, loser],
            &[0, 0],
            &[0, 0],
            &[2, 4],
            &[CoffTextComdatSelection::Any; 2],
            "shared",
        )
        .unwrap();
        assert_eq!(selected.inputs.len(), 1);
        assert_eq!(
            &selected.section_rebindings[..],
            &[CoffSectionRebinding {
                discarded: loser_identity,
                selected: winner_identity,
            }]
        );

        let relocation = PeReadonlyAbsoluteRelocation {
            readonly_owner: ".rdata$shared",
            readonly_identity: Some(CoffSectionIdentity::new(5, 13).unwrap()),
            readonly_offset: 8,
            target_symbol: ".text$shared",
            target_identity: Some(loser_identity),
            target_offset: 2,
            addend: -7,
            kind: mrml_rustc::linker::PeReadonlyRelocationKind::Address64,
        };
        let rebound = rebind_selected_readonly_comdat_target(&selected, relocation).unwrap();
        assert_eq!(rebound.target_identity, Some(winner_identity));
        assert_eq!(rebound.target_offset, relocation.target_offset);
        assert_eq!(rebound.addend, relocation.addend);
        assert_eq!(rebound.readonly_identity, relocation.readonly_identity);
        assert_eq!(rebound.kind, relocation.kind);

        let unproven = selected_link_inputs(
            &[winner],
            &[0],
            &[0],
            &[2],
            &[CoffTextComdatSelection::Any],
            "shared",
        )
        .unwrap();
        assert_eq!(
            rebind_selected_readonly_comdat_target(&unproven, relocation)
                .unwrap()
                .target_identity,
            Some(loser_identity)
        );
        assert!(
            rebind_selected_readonly_comdat_target(
                &selected,
                PeReadonlyAbsoluteRelocation {
                    target_offset: winner.text.len() + 1,
                    ..relocation
                },
            )
            .is_err()
        );
    }

    #[test]
    fn retains_exact_text_sections_referenced_by_readonly_relocations() {
        let identity = CoffSectionIdentity::new(9, 25).unwrap();
        let entry = LinkInput {
            symbol: "entry",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let target = LinkInput {
            symbol: ".text$local",
            symbol_target: LinkDefinitionTarget::CoffTextSection {
                identity,
                offset: 0,
            },
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let definitions = [LinkDefinition {
            symbol: "callback",
            target: LinkDefinitionTarget::Text(4),
        }];
        let sibling_relocations = [
            LinkRelocation {
                offset: 0,
                target: LinkRelocationTarget::Symbol("late_dependency"),
                addend: -4,
            },
            LinkRelocation {
                offset: 4,
                target: LinkRelocationTarget::RequiredSymbol("late_sibling_dependency"),
                addend: -4,
            },
        ];
        let sibling = LinkInput {
            symbol: "helper",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &definitions,
            text: &[0; 8],
            readonly_data: &[],
            relocations: &sibling_relocations,
        };
        let transitive_relocations = [LinkRelocation {
            offset: 0,
            target: LinkRelocationTarget::Symbol("transitive_dependency"),
            addend: -4,
        }];
        let dependency = LinkInput {
            symbol: "late_dependency",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0; 4],
            readonly_data: &[],
            relocations: &transitive_relocations,
        };
        let sibling_dependency = LinkInput {
            symbol: "late_sibling_dependency",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let transitive_dependency = LinkInput {
            symbol: "transitive_dependency",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let inputs = [
            entry,
            target,
            sibling,
            dependency,
            sibling_dependency,
            transitive_dependency,
        ];
        let mut selected = selected_link_inputs(
            &inputs,
            &[0, 4, 4, 5, 6, 7],
            &[0, 7, 7, 9, 11, 13],
            &[0, 8, 8, 10, 12, 14],
            &[CoffTextComdatSelection::None; 6],
            "entry",
        )
        .unwrap();
        assert_eq!(selected.inputs.len(), 1);
        let relocation = [PeReadonlyAbsoluteRelocation {
            readonly_owner: "entry",
            readonly_identity: None,
            readonly_offset: 0,
            target_symbol: ".text$local",
            target_identity: Some(identity),
            target_offset: 0,
            addend: 0,
            kind: mrml_rustc::linker::PeReadonlyRelocationKind::Address64,
        }];
        assert!(
            retain_exact_readonly_relocation_targets(
                &inputs,
                &[0, 4, 4, 5, 6, 7],
                &[0, 7, 7, 9, 11, 13],
                &[0, 8, 8, 10, 12, 14],
                &[CoffTextComdatSelection::None; 6],
                &mut selected,
                &relocation,
            )
            .unwrap()
        );
        assert_eq!(selected.inputs.len(), 3);
        assert_eq!(selected.archive_group[1], 4);
        assert_eq!(selected.archive_member[1], 7);
        assert_eq!(selected.source_object[1], 8);
        assert_eq!(selected.inputs[2].additional_definitions, &definitions);
        assert!(
            retain_named_code_targets(
                &inputs,
                &[0, 4, 4, 5, 6, 7],
                &[0, 7, 7, 9, 11, 13],
                &[0, 8, 8, 10, 12, 14],
                &[CoffTextComdatSelection::None; 6],
                &mut selected,
                1,
            )
            .unwrap()
        );
        assert_eq!(selected.inputs.len(), 5);
        assert_eq!(selected.inputs[3].symbol, "late_dependency");
        assert_eq!(selected.inputs[4].symbol, "late_sibling_dependency");
        assert!(
            selected
                .inputs
                .iter()
                .all(|input| input.symbol != "transitive_dependency")
        );
        assert!(
            retain_named_code_targets(
                &inputs,
                &[0, 4, 4, 5, 6, 7],
                &[0, 7, 7, 9, 11, 13],
                &[0, 8, 8, 10, 12, 14],
                &[CoffTextComdatSelection::None; 6],
                &mut selected,
                3,
            )
            .unwrap()
        );
        assert_eq!(selected.inputs.len(), 6);
        assert_eq!(selected.inputs[5].symbol, "transitive_dependency");
        assert!(
            !retain_exact_readonly_relocation_targets(
                &inputs,
                &[0, 4, 4, 5, 6, 7],
                &[0, 7, 7, 9, 11, 13],
                &[0, 8, 8, 10, 12, 14],
                &[CoffTextComdatSelection::None; 6],
                &mut selected,
                &relocation,
            )
            .unwrap()
        );
    }

    #[test]
    fn retains_unique_named_code_targets_referenced_only_by_writable_data() {
        let callback_identity = CoffSectionIdentity::new(21, 3).unwrap();
        let callback_definitions = [LinkDefinition {
            symbol: "callback",
            target: LinkDefinitionTarget::CoffTextSection {
                identity: callback_identity,
                offset: 1,
            },
        }];
        let entry = LinkInput {
            symbol: "entry",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let callback = LinkInput {
            symbol: ".text$callback",
            symbol_target: LinkDefinitionTarget::CoffTextSection {
                identity: callback_identity,
                offset: 0,
            },
            additional_definitions: &callback_definitions,
            text: &[0x90, 0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let callback_unwind = LinkInput {
            symbol: ".xdata$callback",
            symbol_target: LinkDefinitionTarget::CoffSection {
                identity: CoffSectionIdentity::new(21, 4).unwrap(),
                offset: 0,
            },
            additional_definitions: &[],
            text: &[],
            readonly_data: &[1],
            relocations: &[],
        };
        let inputs = [entry, callback, callback_unwind];
        let mut selected = selected_link_inputs(
            &inputs,
            &[0, 4, 4],
            &[0, 7, 7],
            &[0, 20, 20],
            &[CoffTextComdatSelection::None; 3],
            "entry",
        )
        .unwrap();
        let callback_relocation = [PeWritableRelocation {
            offset: 0,
            target: PeWritableRelocationTarget::TextSymbol("callback"),
        }];
        let writable = [PeWritableData {
            symbol: ".CRT$XIC",
            identity: Some(CoffSectionIdentity::new(20, 5).unwrap()),
            kind: mrml_rustc::linker::PeDataKind::CrtInitializer(
                mrml_rustc::linker::PeCrtInitializerOrder::new(
                    mrml_rustc::linker::PeCrtInitializerFamily::I,
                    b'C',
                )
                .unwrap(),
            ),
            selection: mrml_rustc::linker::PeWritableComdatSelection::None,
            initialized: &[0; 8],
            zeroed_size: 0,
            relocations: &callback_relocation,
        }];
        assert!(
            retain_writable_relocation_targets(
                &inputs,
                &[0, 4, 4],
                &[0, 7, 7],
                &[0, 20, 20],
                &[CoffTextComdatSelection::None; 3],
                &mut selected,
                &writable,
            )
            .unwrap()
        );
        assert_eq!(selected.inputs.len(), 3);
        assert_eq!(&selected.archive_member[..], &[0, 7, 7]);

        let conflicting_definitions = [LinkDefinition {
            symbol: "callback",
            target: LinkDefinitionTarget::CoffTextSection {
                identity: CoffSectionIdentity::new(22, 1).unwrap(),
                offset: 0,
            },
        }];
        let conflicting = LinkInput {
            symbol: ".text$other_callback",
            symbol_target: LinkDefinitionTarget::CoffTextSection {
                identity: CoffSectionIdentity::new(22, 1).unwrap(),
                offset: 0,
            },
            additional_definitions: &conflicting_definitions,
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let ambiguous_inputs = [entry, callback, conflicting];
        let mut ambiguous_selected = selected_link_inputs(
            &ambiguous_inputs,
            &[0, 4, 4],
            &[0, 7, 8],
            &[0, 20, 21],
            &[CoffTextComdatSelection::None; 3],
            "entry",
        )
        .unwrap();
        assert!(
            !retain_writable_relocation_targets(
                &ambiguous_inputs,
                &[0, 4, 4],
                &[0, 7, 8],
                &[0, 20, 21],
                &[CoffTextComdatSelection::None; 3],
                &mut ambiguous_selected,
                &writable,
            )
            .unwrap()
        );
        assert_eq!(&ambiguous_selected.inputs[..], &[entry]);
    }

    #[test]
    fn reports_exact_duplicate_globals_without_colliding_typed_sections() {
        let first_identity = CoffSectionIdentity::new(4, 7).unwrap();
        let second_identity = CoffSectionIdentity::new(5, 9).unwrap();
        let typed_first = LinkInput {
            symbol: ".text$shared",
            symbol_target: LinkDefinitionTarget::CoffTextSection {
                identity: first_identity,
                offset: 0,
            },
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let typed_second = LinkInput {
            symbol: ".text$shared",
            symbol_target: LinkDefinitionTarget::CoffTextSection {
                identity: second_identity,
                offset: 0,
            },
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        assert_eq!(
            duplicate_global_link_symbol(&[typed_first, typed_second]),
            None
        );

        let first = LinkInput {
            symbol: "entry",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let duplicate = [LinkDefinition {
            symbol: "entry",
            target: LinkDefinitionTarget::Text(0),
        }];
        let second = LinkInput {
            symbol: "helper",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &duplicate,
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        assert_eq!(
            duplicate_global_link_symbol(&[first, second]),
            Some("entry")
        );
    }

    #[test]
    fn retains_archive_member_siblings_without_comdat_losers() {
        let entry_relocations = [LinkRelocation {
            offset: 0,
            target: LinkRelocationTarget::Symbol("shared"),
            addend: -4,
        }];
        let entry = LinkInput {
            symbol: "entry",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0; 4],
            readonly_data: &[],
            relocations: &entry_relocations,
        };
        let winner_identity = CoffSectionIdentity::new(2, 5).unwrap();
        let winner_definitions = [LinkDefinition {
            symbol: ".text$shared",
            target: LinkDefinitionTarget::CoffTextSection {
                identity: winner_identity,
                offset: 0,
            },
        }];
        let winner = LinkInput {
            symbol: "shared",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &winner_definitions,
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let identity = CoffSectionIdentity::new(3, 11).unwrap();
        let typed_target = LinkInput {
            symbol: ".text$late",
            symbol_target: LinkDefinitionTarget::CoffTextSection {
                identity,
                offset: 0,
            },
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let loser_identity = CoffSectionIdentity::new(3, 13).unwrap();
        let loser_definitions = [LinkDefinition {
            symbol: ".text$shared",
            target: LinkDefinitionTarget::CoffTextSection {
                identity: loser_identity,
                offset: 0,
            },
        }];
        let loser = LinkInput {
            symbol: "shared",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &loser_definitions,
            text: &[0xcc],
            readonly_data: &[],
            relocations: &[],
        };
        let sibling = LinkInput {
            symbol: "late_helper",
            symbol_target: LinkDefinitionTarget::Text(0),
            additional_definitions: &[],
            text: &[0xc3],
            readonly_data: &[],
            relocations: &[],
        };
        let inputs = [entry, winner, typed_target, loser, sibling];
        let groups = [0, 1, 2, 2, 2];
        let members = [0, 7, 9, 9, 9];
        let sources = [0, 1, 3, 3, 3];
        let policies = [
            CoffTextComdatSelection::None,
            CoffTextComdatSelection::Any,
            CoffTextComdatSelection::None,
            CoffTextComdatSelection::Any,
            CoffTextComdatSelection::None,
        ];
        let mut selected =
            selected_link_inputs(&inputs, &groups, &members, &sources, &policies, "entry").unwrap();
        assert_eq!(selected.inputs.len(), 2);
        assert!(
            retain_input_archive_member(
                &inputs,
                &groups,
                &members,
                &sources,
                &policies,
                &mut selected,
                2,
            )
            .unwrap()
        );
        assert_eq!(selected.inputs.len(), 4);
        assert_eq!(
            selected
                .inputs
                .iter()
                .filter(|input| input.symbol == "shared")
                .count(),
            1
        );
        assert!(selected.inputs.iter().any(|input| {
            matches!(
                input.symbol_target,
                LinkDefinitionTarget::CoffTextSection {
                    identity: candidate,
                    ..
                } if candidate == identity
            )
        }));
        assert!(
            selected
                .inputs
                .iter()
                .any(|input| input.symbol == "late_helper")
        );
        assert_eq!(
            &selected.section_rebindings[..],
            &[CoffSectionRebinding {
                discarded: loser_identity,
                selected: winner_identity,
            }]
        );
    }

    #[test]
    fn preserves_archive_and_member_identity_before_fragment_expansion() {
        run_with_linker_stack(preserves_archive_and_member_identity_on_linker_stack);
    }

    fn preserves_archive_and_member_identity_on_linker_stack() {
        let first = compile_source_function_with_options::<4096, 4096, 8, 8, 8, 32>(
            "#[unsafe(no_mangle)] pub extern \"C\" fn first() -> i32 { 1 }",
            "first",
            ObjectFormat::Elf64,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap();
        let second = compile_source_function_with_options::<4096, 4096, 8, 8, 8, 32>(
            "#[unsafe(no_mangle)] pub extern \"C\" fn second() -> i32 { 2 }",
            "second",
            ObjectFormat::Elf64,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap();
        let explicit = compile_source_function_with_options::<4096, 4096, 8, 8, 8, 32>(
            "#[unsafe(no_mangle)] pub extern \"C\" fn entry() -> i32 { 3 }",
            "entry",
            ObjectFormat::Elf64,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap();
        let mut archive = Vector::with_capacity(16 * 1024).unwrap();
        for byte in b"!<arch>\n" {
            archive.try_push(*byte).unwrap();
        }
        append_archive_member(&mut archive, "first.o/", first.bytes());
        append_archive_member(&mut archive, "second.o/", second.bytes());
        let mut explicit_bytes = Vector::with_capacity(explicit.bytes().len()).unwrap();
        for byte in explicit.bytes() {
            explicit_bytes.try_push(*byte).unwrap();
        }
        let objects = [archive, explicit_bytes];
        let refs = link_object_refs(&objects, ObjectFormat::Elf64, "entry").unwrap();
        assert_eq!(&refs.archive_group[..], &[1, 1, 0]);
        assert_eq!(&refs.archive_member[..], &[1, 2, 0]);
    }

    #[test]
    fn indexed_archive_skips_hundreds_of_unreferenced_non_object_members() {
        run_with_linker_stack(indexed_archive_skips_hundreds_on_linker_stack);
    }

    #[test]
    fn empty_archive_index_does_not_poison_later_index_selection() {
        run_with_linker_stack(empty_archive_index_does_not_poison_later_index_selection_on_stack);
    }

    fn empty_archive_index_does_not_poison_later_index_selection_on_stack() {
        let entry = compile_source_function_with_options::<4096, 4096, 8, 8, 8, 32>(
            "#[unsafe(no_mangle)] pub extern \"C\" fn entry() -> i32 { 42 }",
            "entry",
            ObjectFormat::Elf64,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap();
        let mut empty = Vector::with_capacity(1024).unwrap();
        empty.try_extend_from_slice(b"!<arch>\n").unwrap();
        append_archive_member(&mut empty, "/", &[0; 8]);
        append_archive_member(&mut empty, "unused.o/", b"not an object");

        let mut indexed = Vector::with_capacity(8 * 1024).unwrap();
        indexed.try_extend_from_slice(b"!<arch>\n").unwrap();
        let index = [0, 0, 0, 1, 0, 0, 0, 82, b'e', b'n', b't', b'r', b'y', 0];
        append_archive_member(&mut indexed, "/", &index);
        append_archive_member(&mut indexed, "entry.o/", entry.bytes());

        let archives = [empty, indexed];
        let refs = link_object_refs(&archives, ObjectFormat::Elf64, "entry").unwrap();
        assert_eq!(&refs.bytes[..], &[entry.bytes()]);
        assert_eq!(&refs.archive_group[..], &[2]);
        assert_eq!(&refs.archive_member[..], &[1]);
    }

    fn indexed_archive_skips_hundreds_on_linker_stack() {
        let entry = compile_source_function_with_options::<4096, 4096, 8, 8, 8, 32>(
            "#[unsafe(no_mangle)] pub extern \"C\" fn entry() -> i32 { 42 }",
            "entry",
            ObjectFormat::Elf64,
            TargetLayout::X86_64,
            CodegenOptions::CHECKED,
        )
        .unwrap();
        let mut archive = Vector::with_capacity(64 * 1024).unwrap();
        for byte in b"!<arch>\n" {
            archive.try_push(*byte).unwrap();
        }
        let index = [0, 0, 0, 1, 0, 0, 0, 82, b'e', b'n', b't', b'r', b'y', 0];
        append_archive_member(&mut archive, "/", &index);
        append_archive_member(&mut archive, "entry.o/", entry.bytes());
        for _ in 0..300 {
            append_archive_member(&mut archive, "unused.o/", b"not an object");
        }

        let objects = [archive];
        let refs = link_object_refs(&objects, ObjectFormat::Elf64, "entry").unwrap();
        assert_eq!(refs.bytes.len(), 1);
        assert_eq!(&refs.archive_group[..], &[1]);
        assert_eq!(&refs.archive_member[..], &[1]);
        assert_eq!(refs.bytes[0], entry.bytes());
    }
}
