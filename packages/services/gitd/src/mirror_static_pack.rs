//! Legacy SHA-1 static pack listing. The hosted reader accepts a single pair.

pub(crate) const MAX_LISTING_BYTES: u64 = 128;

pub(crate) fn pack_files(listing: &str) -> Result<Option<[String; 2]>, &'static str> {
    if listing.is_empty() {
        return Ok(None);
    }

    let name = listing
        .strip_prefix("P pack-")
        .and_then(|line| line.strip_suffix(".pack\n\n"))
        .filter(|name| {
            name.len() == 40 && name.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or("invalid snapshot pack inventory")?;

    Ok(Some([
        format!("objects/pack/pack-{name}.pack"),
        format!("objects/pack/pack-{name}.idx"),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_listing_identifies_one_pair_without_accepting_multiple_packs() {
        let first = "P pack-0123456789abcdef0123456789abcdef01234567.pack";
        let second = "P pack-123456789abcdef0123456789abcdef012345678.pack";
        assert_eq!(pack_files(""), Ok(None));
        let single = format!("{first}\n\n");
        assert_eq!(
            pack_files(&single),
            Ok(Some([
                String::from("objects/pack/pack-0123456789abcdef0123456789abcdef01234567.pack"),
                String::from("objects/pack/pack-0123456789abcdef0123456789abcdef01234567.idx"),
            ]))
        );
        let both = format!("{first}\n{second}\n\n");
        assert!(both.len() as u64 <= MAX_LISTING_BYTES);
        assert_eq!(pack_files(&both), Err("invalid snapshot pack inventory"));
    }
}
