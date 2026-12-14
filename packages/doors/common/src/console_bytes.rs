//! Fixed-budget console byte storage shared by Doors ABI adapters.

/// Ceiling for the initial Doors console transport.
pub const MAX_CONSOLE_BYTES: usize = 4096;

/// Appends to caller-owned storage and returns the new end of the prefix.
/// Returns `None` without writing if the storage or budget would be exceeded.
/// The caller establishes output authorization before lending the storage.
pub fn append(storage: &mut [u8], written: usize, budget: usize, bytes: &[u8]) -> Option<usize> {
    let limit = storage.len().min(budget).min(MAX_CONSOLE_BYTES);
    let end = written.checked_add(bytes.len()).filter(|end| *end <= limit)?;
    storage[written..end].copy_from_slice(bytes);
    Some(end)
}
