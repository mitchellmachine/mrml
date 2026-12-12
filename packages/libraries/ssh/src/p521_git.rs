//! Decodes the pinned OpenSSH P-521 Git signature profile for a curve verifier.

use crate::keyfile::{base64_decode, base64_encode};
use crate::{BinaryReader, BinaryWriter, ProtocolError};
use mrml_crypto::{Sha512, ecdsa_p521_sha512_verify_digest};
use mrml_runtime::Text;

const KEY_TYPE: &[u8] = b"ecdsa-sha2-nistp521";
const CURVE: &[u8] = b"nistp521";
const MAGIC: &[u8] = b"SSHSIG";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----\n";
const END: &str = "\n-----END SSH SIGNATURE-----";
const MAX_PUBLIC_LINE: usize = 256;
const MAX_ARMOR: usize = 768;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
const SCALAR_BYTES: usize = 66;
const POINT_BYTES: usize = 1 + 2 * SCALAR_BYTES;
const ORDER: [u8; SCALAR_BYTES] = [
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfa, 0x51, 0x86,
    0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09,
    0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f,
    0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09,
];

/// A pinned, uncompressed SEC 1 point in the P-521 field. This wrapper
/// constrains the wire encoding. The curve verifier must check membership.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct P521GitPublicKey([u8; POINT_BYTES]);

/// Public cryptographic inputs derived from one exact Git payload and SSHSIG.
/// Constructing this value does not verify an elliptic-curve signature.
#[derive(Debug, Eq, PartialEq)]
pub struct P521GitVerificationInput<'a> {
    pub point: &'a [u8; POINT_BYTES],
    pub digest: [u8; 64],
    pub r: [u8; SCALAR_BYTES],
    pub s: [u8; SCALAR_BYTES],
}

impl P521GitPublicKey {
    /// Parses an algorithm and a canonical base64 key blob, without options.
    pub fn parse(public_line: &str) -> Result<Self, ProtocolError> {
        if public_line.len() > MAX_PUBLIC_LINE {
            return Err(ProtocolError::Length);
        }
        let line = public_line.strip_suffix('\n').unwrap_or(public_line);
        let (algorithm, blob) = line.split_once(' ').ok_or(ProtocolError::InvalidPublicKey)?;
        if algorithm.as_bytes() != KEY_TYPE {
            return Err(ProtocolError::InvalidPublicKey);
        }
        let decoded = base64_decode(blob)?;
        if base64_encode(&decoded).as_str() != blob {
            return Err(ProtocolError::InvalidPublicKey);
        }
        read_key(&decoded)
    }

    /// Verifies the exact unsigned commit payload against this pinned Git key.
    pub fn verify_git(&self, payload: &[u8], armor: &str) -> Result<(), ProtocolError> {
        let input = self.prepare(payload, armor)?;
        ecdsa_p521_sha512_verify_digest(input.point, &input.digest, &input.r, &input.s)
            .map_err(|_| ProtocolError::Authentication)
    }

    /// Prepares the SHA-512 ECDSA inputs for the repository's exact unsigned
    /// Git payload, using the fixed Git namespace and the pinned public key.
    pub fn prepare(
        &self,
        payload: &[u8],
        armor: &str,
    ) -> Result<P521GitVerificationInput<'_>, ProtocolError> {
        if payload.len() > MAX_PAYLOAD || armor.len() > MAX_ARMOR {
            return Err(ProtocolError::Length);
        }
        let armor = armor.strip_suffix('\n').unwrap_or(armor);
        let body = armor.strip_prefix(BEGIN).and_then(|s| s.strip_suffix(END))
            .ok_or(ProtocolError::Authentication)?;
        let mut encoded = Text::new();
        for line in body.split('\n') {
            if line.is_empty()
                || !line.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
            {
                return Err(ProtocolError::Authentication);
            }
            encoded.push_str(line);
        }
        let decoded = base64_decode(&encoded)?;
        if base64_encode(&decoded) != encoded {
            return Err(ProtocolError::Authentication);
        }
        let mut reader = BinaryReader::new(decoded.strip_prefix(MAGIC)
            .ok_or(ProtocolError::Authentication)?);
        if reader.u32()? != 1
            || read_key(reader.string()?)? != *self
            || reader.string()? != b"git"
            || !reader.string()?.is_empty()
            || reader.string()? != b"sha512"
        {
            return Err(ProtocolError::Authentication);
        }
        let mut signature = BinaryReader::new(reader.string()?);
        if reader.remaining() != 0 || signature.string()? != KEY_TYPE {
            return Err(ProtocolError::Authentication);
        }
        let mut scalars = BinaryReader::new(signature.string()?);
        let r = positive_scalar(scalars.string()?)?;
        let s = positive_scalar(scalars.string()?)?;
        if scalars.remaining() != 0 || signature.remaining() != 0 {
            return Err(ProtocolError::Authentication);
        }

        let mut fields = BinaryWriter::new();
        fields.string(b"git")?;
        fields.string(b"")?;
        fields.string(b"sha512")?;
        fields.string(&Sha512::digest(payload))?;
        let mut digest = Sha512::new();
        digest.update(MAGIC);
        digest.update(&fields.finish());
        Ok(P521GitVerificationInput { point: &self.0, digest: digest.finalize(), r, s })
    }
}

fn read_key(blob: &[u8]) -> Result<P521GitPublicKey, ProtocolError> {
    let mut reader = BinaryReader::new(blob);
    if reader.string()? != KEY_TYPE || reader.string()? != CURVE {
        return Err(ProtocolError::InvalidPublicKey);
    }
    let point: [u8; POINT_BYTES] =
        reader.string()?.try_into().map_err(|_| ProtocolError::InvalidPublicKey)?;
    let in_field = |coordinate: &[u8]| {
        coordinate[0] < 2
            && !(coordinate[0] == 1 && coordinate[1..].iter().all(|&b| b == 0xff))
    };
    if reader.remaining() != 0 || point[0] != 4
        || !in_field(&point[1..1 + SCALAR_BYTES]) || !in_field(&point[1 + SCALAR_BYTES..])
    {
        return Err(ProtocolError::InvalidPublicKey);
    }
    Ok(P521GitPublicKey(point))
}

fn positive_scalar(bytes: &[u8]) -> Result<[u8; SCALAR_BYTES], ProtocolError> {
    // A positive SSH mpint needs one sign byte only if its high bit is set.
    let magnitude = match bytes {
        [0, next, ..] if next & 0x80 != 0 => &bytes[1..],
        [first, ..] if *first != 0 && first & 0x80 == 0 => bytes,
        _ => return Err(ProtocolError::Authentication),
    };
    let start = SCALAR_BYTES.checked_sub(magnitude.len()).ok_or(ProtocolError::Length)?;
    let mut scalar = [0; SCALAR_BYTES];
    scalar[start..].copy_from_slice(magnitude);
    if scalar >= ORDER {
        return Err(ProtocolError::Authentication);
    }
    Ok(scalar)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The independently OpenSSH-verified public Git object 23ffacddcb8f1ca4478d95215ad8bf50888f0304.
    const PIN: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAGNtvrZseEoVQFmnfzlH9wnsrz3pzPrf8TMmmSEHc4jVK3eE3eCBSMZZq81ecjB2gAojbNkQDZZAov0/eQMT8Ok7wC+L7g0c2xcJDyM+vdowcEBMKyuvxXw6ajk7ZGxok5sQfA3wuUqz4CPcl9AipVzKUfHS7Uoiawfq/SqzvUkzrML7w==";
    const PAYLOAD: &[u8] = br"tree 494b3ce84028cd5f21b5437085c7deaa2afadc9c
parent fbcccc2ad026bc651b0793e2241716f4a017f660
author Mitchell Renouf <mitchellrenouf@mrml.ca> 1796999280 -0330
committer Mitchell Renouf <mitchellrenouf@mrml.ca> 1796999280 -0330

Document GPT-OSS 20B CUDA benchmarks
";
    const ARMOR: &str = r"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAKwAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQAAAI
UEAY22+tmx4ShVAWad/OUf3CeyvPenM+t/xMyaZIQdziNUrd4Td4IFIxlmrzV5yMHaACiN
s2RANlkCi/T95AxPw6TvAL4vuDRzbFwkPIz692jBwQEwrK6/FfDpqOTtkbGiTmxB8DfC5S
rPgI9yX0CKlXMpR8dLtSiJrB+r9KrO9STOswvvAAAAA2dpdAAAAAAAAAAGc2hhNTEyAAAA
pQAAABNlY2RzYS1zaGEyLW5pc3RwNTIxAAAAigAAAEF/bo/Xccn3+gTCa8j+m4oixoPPyw
/X8tQBYeuLtSeYBIaYfh7Z2JbSdFGdQOBgnoU2I/PUtiRArZormVrURZ4hEwAAAEE29hfG
Fn7KV7W6bgD1Xhkj3M7KVkKCvvOMKtGvV6Yu1BXnES62U6QdORkoSO/+bwph+UHjaBw7/v
vZdfduwGeluw==
-----END SSH SIGNATURE-----
";
    // Independent SHA-512 over the OpenSSH signing transcript.
    const DIGEST: &str = "74037920e633d646a713b355f6142e5e07efc43482a09a964f34575b1d905d23f4ce0c867f11a7c579c67a4bc0dd97ab2a896dfcffcdb56e43c2a80a507a7569";

    #[test]
    fn prepares_exact_public_git_commit_and_binds_payload() {
        let key = P521GitPublicKey::parse(PIN).unwrap();
        let input = key.prepare(PAYLOAD, ARMOR).unwrap();
        let expected: [u8; 64] = core::array::from_fn(|index| {
            u8::from_str_radix(&DIGEST[index * 2..index * 2 + 2], 16).unwrap()
        });
        assert_eq!(input.digest, expected);
        assert_eq!(key.verify_git(PAYLOAD, ARMOR), Ok(()));
        assert!(key.verify_git(b"changed", ARMOR).is_err());
        assert_ne!(key.prepare(b"changed", ARMOR).unwrap().digest, expected);
    }

    #[test]
    fn requires_pin_namespace_hash_and_canonical_envelope() {
        let key = P521GitPublicKey::parse(PIN).unwrap();
        let oversized = [b'A'; MAX_ARMOR + 1];
        let text = core::str::from_utf8(&oversized).unwrap();
        assert!(matches!(P521GitPublicKey::parse(text), Err(ProtocolError::Length)));
        assert!(matches!(key.prepare(PAYLOAD, text), Err(ProtocolError::Length)));
        assert!(P521GitPublicKey::parse(&PIN.replace(' ', "\t")).is_err());
        assert!(P521GitPublicKey::parse(&mrml_runtime::mrml_format!("{PIN} comment")).is_err());
        assert!(key.prepare(PAYLOAD, &mrml_runtime::mrml_format!("{ARMOR}\n")).is_err());
        let (_, blob) = PIN.split_once(' ').unwrap();
        let mut alternate = base64_decode(blob).unwrap();
        let last = alternate.len() - 1;
        alternate[last] ^= 1;
        let alternate = read_key(&alternate).unwrap();
        assert!(alternate.prepare(PAYLOAD, ARMOR).is_err());
        let input = ARMOR.trim_end_matches('\n').strip_prefix(BEGIN).unwrap().strip_suffix(END).unwrap();
        let decoded = base64_decode(input).unwrap();
        let mut wrong_version = decoded.clone();
        wrong_version[MAGIC.len() + 3] = 2;
        let armor = mrml_runtime::mrml_format!("{BEGIN}{}{END}", base64_encode(&wrong_version));
        assert!(key.prepare(PAYLOAD, &armor).is_err());
        for field in [b"git".as_slice(), b"sha512".as_slice()] {
            let mut changed = decoded.clone();
            let start = changed.windows(field.len()).position(|part| part == field).unwrap();
            changed[start] ^= 1;
            let armor = mrml_runtime::mrml_format!("{BEGIN}{}{END}", base64_encode(&changed));
            assert!(key.prepare(PAYLOAD, &armor).is_err());
        }
        let mut extra = decoded;
        extra.push(0);
        let armor = mrml_runtime::mrml_format!("{BEGIN}{}{END}", base64_encode(&extra));
        assert!(key.prepare(PAYLOAD, &armor).is_err());
    }

    #[test]
    fn scalar_mpints_are_minimal_positive_and_below_the_order() {
        for invalid in [&[][..], &[0], &[0, 1], &[0x80], &[0, 0, 0x80], &ORDER, &[1; 67]] {
            assert!(positive_scalar(invalid).is_err());
        }
        assert_eq!(positive_scalar(&[1]).unwrap()[65], 1);
        assert_eq!(positive_scalar(&[0, 0x80]).unwrap()[65], 0x80);
        let mut largest = ORDER;
        largest[65] -= 1;
        assert_eq!(positive_scalar(&largest).unwrap(), largest);
    }
}
