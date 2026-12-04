use crate::keyfile::base64_decode;
use crate::{
    BinaryReader, BinaryWriter, ProtocolError, RsaPublicKey, parse_rsa_public_line, verify_sshsig,
};
use mrml_crypto::{Sha256, Sha512, ed25519_public_is_valid, ed25519_verify};
use mrml_runtime::Vector;

pub enum AllowedSigningKey {
    Rsa(RsaPublicKey),
    Ed25519([u8; 32]),
}

impl AllowedSigningKey {
    pub fn parse(source: &str) -> Result<Self, ProtocolError> {
        if !source
            .split_ascii_whitespace()
            .any(|field| field == "ssh-ed25519")
        {
            return parse_rsa_public_line(source).map(Self::Rsa);
        }
        // Only a single, unconditional principal binding is supported.
        let mut fields = source
            .trim_end_matches(['\r', '\n'])
            .split_ascii_whitespace();
        let principal = fields.next().ok_or(ProtocolError::InvalidPublicKey)?;
        if !principal
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
            || fields.next() != Some("ssh-ed25519")
            || source.trim_end_matches(['\r', '\n']).contains(['\r', '\n'])
        {
            return Err(ProtocolError::InvalidPublicKey);
        }
        let blob = base64_decode(fields.next().ok_or(ProtocolError::InvalidPublicKey)?)?;
        if fields.next().is_some() {
            return Err(ProtocolError::InvalidPublicKey);
        }
        let key = read_ed25519_key(&blob)?;
        if !ed25519_public_is_valid(&key) {
            return Err(ProtocolError::InvalidPublicKey);
        }
        Ok(Self::Ed25519(key))
    }

    pub fn ed25519_fingerprint(&self) -> Result<mrml_runtime::Text, ProtocolError> {
        let Self::Ed25519(key) = self else { return Err(ProtocolError::InvalidPublicKey); };
        let mut wire = BinaryWriter::new();
        wire.string(b"ssh-ed25519")?;
        wire.string(key)?;
        let encoded = crate::keyfile::base64_encode(&Sha256::digest(&wire.finish()));
        Ok(mrml_runtime::mrml_format!("SHA256:{}", encoded.trim_end_matches('=')))
    }

    pub fn verify_git(&self, message: &[u8], armor: &str) -> Result<(), ProtocolError> {
        match self {
            Self::Rsa(key) => verify_sshsig(key, "git", message, armor),
            Self::Ed25519(key) => verify_ed25519_git(key, message, armor),
        }
    }
}

fn read_ed25519_key(blob: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let mut reader = BinaryReader::new(blob);
    if reader.string()? != b"ssh-ed25519" {
        return Err(ProtocolError::InvalidPublicKey);
    }
    let key = reader
        .string()?
        .try_into()
        .map_err(|_| ProtocolError::InvalidPublicKey)?;
    if reader.remaining() != 0 {
        return Err(ProtocolError::InvalidPublicKey);
    }
    Ok(key)
}

fn verify_ed25519_git(key: &[u8; 32], message: &[u8], armor: &str) -> Result<(), ProtocolError> {
    let body = armor
        .trim()
        .strip_prefix("-----BEGIN SSH SIGNATURE-----")
        .and_then(|text| text.strip_suffix("-----END SSH SIGNATURE-----"))
        .ok_or(ProtocolError::Authentication)?;
    let envelope = base64_decode(body)?;
    let mut reader = BinaryReader::new(
        envelope
            .strip_prefix(b"SSHSIG")
            .ok_or(ProtocolError::Authentication)?,
    );
    if reader.u32()? != 1
        || read_ed25519_key(reader.string()?)? != *key
        || reader.string()? != b"git"
        || !reader.string()?.is_empty()
    {
        return Err(ProtocolError::Authentication);
    }
    let hash = reader.string()?;
    let mut transcript = BinaryWriter::new();
    transcript.string(b"git")?;
    transcript.string(b"")?;
    transcript.string(hash)?;
    match hash {
        b"sha256" => transcript.string(&Sha256::digest(message))?,
        b"sha512" => transcript.string(&Sha512::digest(message))?,
        _ => return Err(ProtocolError::Authentication),
    }
    let mut signed = Vector::from(*b"SSHSIG");
    signed.extend(transcript.finish());
    let mut signature = BinaryReader::new(reader.string()?);
    if reader.remaining() != 0 || signature.string()? != b"ssh-ed25519" {
        return Err(ProtocolError::Authentication);
    }
    let bytes = signature
        .string()?
        .try_into()
        .map_err(|_| ProtocolError::Authentication)?;
    if signature.remaining() != 0 || !ed25519_verify(key, &signed, bytes) {
        return Err(ProtocolError::Authentication);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent OpenSSH signature from published Git commit d2bc51bf.
    const ALLOWED: &str = "361605294+mitchellmachine@users.noreply.github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBdPb/C0t67FwfrDcaWT/ELronUf5dvmPCr2NQpzlHPQ";
    const PAYLOAD: &[u8] = b"tree 08f39a77a6ceb760ea6baafabaf3845c3e9ae3d9\nparent 530c919ccc2c2499789781dcb4b534a9a6040f6e\nauthor Mitchell Renouf <mitchellrenouf@mrml.ca> 1796317463 -0330\ncommitter Mitchell Renouf <mitchellrenouf@mrml.ca> 1796317463 -0330\n\nIntegrate scoped cleanup presentation and offline warning PCM\n\nRestaged from signed foundation 34cc3a437ea82d95d6c05d4fcad2481624da2016 on 530c919ccc2c2499789781dcb4b534a9a6040f6e.\n";
    const ARMOR: &str = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgF09v8LS3rsXB+sNxpZP8QuuidR\n/l2+Y8KvY1CnOUc9AAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5\nAAAAQLO1I7K21HjmUZp8VX1VyZvAZTvLp1aV9glwZUx1OwnUDJ6L7rsxmUdvuMn1WkHnRg\nxU6hnlTAOBlUavooqKwQE=\n-----END SSH SIGNATURE-----\n";

    #[test]
    fn published_git_signature_authenticates_the_exact_payload_and_key() {
        let key = AllowedSigningKey::parse(ALLOWED).unwrap();
        assert!(key.verify_git(PAYLOAD, ARMOR).is_ok());
        assert!(key.verify_git(b"changed", ARMOR).is_err());
        let other = AllowedSigningKey::Ed25519(mrml_crypto::ed25519_public(&[7; 32]));
        assert!(other.verify_git(PAYLOAD, ARMOR).is_err());
        assert!(
            AllowedSigningKey::parse(&ALLOWED.replace(" ssh-", " cert-authority ssh-")).is_err()
        );
    }
}
