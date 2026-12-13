use crate::repository_text::{self, ReadError};
use crate::schema::{InterfaceSchema, MAX_INTERFACE_SCHEMA_BYTES};
use std::fs;
use std::io::Write;
use std::path::Path;

pub(super) fn run(args: &[String]) -> Result<(), String> {
    if args.len() != 3 || !matches!(args[0].as_str(), "generate-rust" | "generate-storage-sdk") {
        return Err(
            "InterfaceUsageError { expected: generate-rust or generate-storage-sdk SCHEMA OUTPUT }"
                .into(),
        );
    }
    let input_path = Path::new(&args[1]);
    let bytes =
        repository_text::read_regular_bytes(input_path, 1, MAX_INTERFACE_SCHEMA_BYTES as u64)
            .map_err(|error| match error {
                ReadError::Metadata(error) => {
                    format!("InterfaceSchemaMetadataError {{ detail: {error} }}")
                }
                ReadError::Read(error) => format!("InterfaceSchemaReadError {{ detail: {error} }}"),
                ReadError::Size(bytes) => {
                    format!("InterfaceSchemaLengthError {{ bytes: {bytes} }}")
                }
                ReadError::NotRegular => "InterfaceSchemaNotRegularFile".into(),
            })?;
    let schema = InterfaceSchema::parse(&bytes)
        .map_err(|error| format!("InterfaceSchemaError {{ detail: {error:?} }}"))?;
    let generated = if args[0] == "generate-storage-sdk" {
        schema.generate_storage_sdk()?.to_owned()
    } else {
        schema.generate_rust()
    };
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[2])
        .map_err(|error| format!("InterfaceOutputCreateError {{ detail: {error} }}"))?;
    output
        .write_all(generated.as_bytes())
        .map_err(|error| format!("InterfaceOutputWriteError {{ detail: {error} }}"))?;
    output
        .sync_all()
        .map_err(|error| format!("InterfaceOutputSyncError {{ detail: {error} }}"))?;
    let fingerprint = schema
        .fingerprint()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    println!(
        "interface={} generation={} fingerprint={fingerprint}",
        schema.identity().name(),
        schema.identity().generation()
    );
    Ok(())
}
