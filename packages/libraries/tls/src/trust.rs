use crate::{Certificate, CertificateError};
use mrml_runtime::Vector;

pub fn verify_server_chain_at(
    chain: &[&[u8]],
    approved_roots: &[&[u8]],
    now_unix: u64,
    max_chain_length: usize,
) -> Result<(), CertificateError> {
    if chain.is_empty()
        || chain.len() > max_chain_length
        || max_chain_length == 0
        || approved_roots.is_empty()
    {
        return Err(CertificateError::PathLengthExceeded);
    }
    for (subordinate_ca_count, pair) in chain.windows(2).enumerate() {
        let child = Certificate::parse(pair[0])?;
        let issuer = Certificate::parse(pair[1])?;
        issuer.require_certificate_signing()?;
        issuer.enforce_ca_path_length(subordinate_ca_count)?;
        issuer.verify_time(now_unix)?;
        child.verify_signed_by(&issuer)?;
    }
    let last = Certificate::parse(chain[chain.len() - 1])?;
    for root_der in approved_roots {
        let root = match Certificate::parse(root_der) {
            Ok(root) => root,
            Err(CertificateError::UnsupportedAlgorithm) => continue,
            Err(error) => return Err(error),
        };
        root.require_certificate_signing()?;
        root.verify_time(now_unix)?;
        let subordinate_ca_count =
            chain
                .len()
                .saturating_sub(if *root_der == chain[chain.len() - 1] {
                    2
                } else {
                    1
                });
        root.enforce_ca_path_length(subordinate_ca_count)?;
        if last.same_trust_identity(&root) || last.verify_signed_by(&root).is_ok() {
            return Ok(());
        }
    }
    Err(CertificateError::UntrustedIssuer)
}

pub fn verify_server_chain(hostname: &str, chain: &[&[u8]]) -> Result<(), CertificateError> {
    let leaf_der = *chain.first().ok_or(CertificateError::Malformed)?;
    let presented_last_der = *chain.last().ok_or(CertificateError::Malformed)?;
    let leaf = Certificate::parse(leaf_der)?;
    leaf.require_server_auth()?;
    leaf.verify_hostname(hostname)?;
    leaf.verify_time_now()?;
    for (subordinate_ca_count, pair) in chain.windows(2).enumerate() {
        let child = Certificate::parse(pair[0])?;
        let issuer = Certificate::parse(pair[1])?;
        issuer.require_certificate_signing()?;
        issuer.enforce_ca_path_length(subordinate_ca_count)?;
        issuer.verify_time_now()?;
        child.verify_signed_by(&issuer)?;
    }
    let last = Certificate::parse(presented_last_der)?;
    let mut trusted = false;
    let mut store_available = false;
    if let Some(path) = mrml_runtime::environment_variable("MRML_CA_BUNDLE") {
        let bundle = mrml_runtime::read_file_bounded(&path, 8 * 1024 * 1024)
            .map_err(|_| CertificateError::TrustStoreUnavailable)?;
        store_available = true;
        for_each_pem_certificate(&bundle, |der| {
            if let Ok(root) = Certificate::parse(der) {
                let subordinate_ca_count = chain
                    .len()
                    .saturating_sub(if der == presented_last_der { 2 } else { 1 });
                if root.require_certificate_signing().is_ok()
                    && root.enforce_ca_path_length(subordinate_ca_count).is_ok()
                    && root.verify_time_now().is_ok()
                    && (last.same_trust_identity(&root) || last.verify_signed_by(&root).is_ok())
                {
                    trusted = true;
                    return false;
                }
            }
            true
        })?;
    }
    #[cfg(windows)]
    {
        if mrml_runtime::visit_root_certificates(|der| {
            if let Ok(root) = Certificate::parse(der) {
                let subordinate_ca_count = chain
                    .len()
                    .saturating_sub(if der == presented_last_der { 2 } else { 1 });
                if root.require_certificate_signing().is_ok()
                    && root.enforce_ca_path_length(subordinate_ca_count).is_ok()
                    && root.verify_time_now().is_ok()
                    && (last.same_trust_identity(&root) || last.verify_signed_by(&root).is_ok())
                {
                    trusted = true;
                    return false;
                }
            }
            true
        }) {
            store_available = true;
        }
    }
    #[cfg(unix)]
    {
        let paths = [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
        ];
        let mut bundle = None;
        for path in paths {
            if let Ok(bytes) = mrml_runtime::read_file_bounded(path, 8 * 1024 * 1024) {
                bundle = Some(bytes);
                break;
            }
        }
        if let Some(bundle) = bundle {
            store_available = true;
            for_each_pem_certificate(&bundle, |der| {
                if let Ok(root) = Certificate::parse(der) {
                    let subordinate_ca_count = chain
                        .len()
                        .saturating_sub(if der == presented_last_der { 2 } else { 1 });
                    if root.require_certificate_signing().is_ok()
                        && root.enforce_ca_path_length(subordinate_ca_count).is_ok()
                        && root.verify_time_now().is_ok()
                        && (last.same_trust_identity(&root) || last.verify_signed_by(&root).is_ok())
                    {
                        trusted = true;
                        return false;
                    }
                }
                true
            })?;
        }
    }
    if trusted {
        Ok(())
    } else if store_available {
        Err(CertificateError::UntrustedIssuer)
    } else {
        Err(CertificateError::TrustStoreUnavailable)
    }
}

#[allow(dead_code)]
fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[allow(dead_code)]
fn decode_base64(input: &[u8], output: &mut Vector<u8>) -> Result<(), CertificateError> {
    let mut group = [0u8; 4];
    let mut used = 0;
    let mut ended = false;
    for byte in input.iter().copied() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if ended {
            return Err(CertificateError::Malformed);
        }
        group[used] = byte;
        used += 1;
        if used == 4 {
            let a = base64_value(group[0]).ok_or(CertificateError::Malformed)? as u32;
            let b = base64_value(group[1]).ok_or(CertificateError::Malformed)? as u32;
            let c = if group[2] == b'=' {
                0
            } else {
                base64_value(group[2]).ok_or(CertificateError::Malformed)? as u32
            };
            let d = if group[3] == b'=' {
                0
            } else {
                base64_value(group[3]).ok_or(CertificateError::Malformed)? as u32
            };
            output
                .try_push(((a << 2) | (b >> 4)) as u8)
                .map_err(|_| CertificateError::Malformed)?;
            if group[2] != b'=' {
                output
                    .try_push(((b << 4) | (c >> 2)) as u8)
                    .map_err(|_| CertificateError::Malformed)?;
            }
            if group[3] != b'=' {
                output
                    .try_push(((c << 6) | d) as u8)
                    .map_err(|_| CertificateError::Malformed)?;
            }
            if group[2] == b'=' || group[3] == b'=' {
                ended = true;
            }
            used = 0;
        }
    }
    if used == 0 {
        Ok(())
    } else {
        Err(CertificateError::Malformed)
    }
}

#[allow(dead_code)]
fn for_each_pem_certificate(
    bundle: &[u8],
    mut visitor: impl FnMut(&[u8]) -> bool,
) -> Result<(), CertificateError> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut position = 0;
    while let Some(start) = find(&bundle[position..], BEGIN) {
        let content_start = position + start + BEGIN.len();
        let end =
            find(&bundle[content_start..], END).ok_or(CertificateError::Malformed)? + content_start;
        let mut der = Vector::new();
        decode_base64(&bundle[content_start..end], &mut der)?;
        if !visitor(&der) {
            break;
        }
        position = end + END.len();
    }
    Ok(())
}
#[allow(dead_code)]
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|part| part == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base64_decoder_is_strict() {
        let mut out = Vector::new();
        decode_base64(b"TUlNRQ==", &mut out).unwrap();
        assert_eq!(&out[..], b"MIME");
        assert!(decode_base64(b"A===", &mut Vector::new()).is_err());
    }
}
