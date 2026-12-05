//! Git notes carry a detached ML-DSA-65 proof over the final SSH-signed commit.
use super::{
    GitSignatureFormat, ObjectId, ObjectKind, Repository, RepositoryError, split_commit_signature,
};
use crate::parse_tree_with_format;
use mrml_crypto::{
    ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES, Sha256, ml_dsa_65_verify,
};
use mrml_ssh::AllowedSigningKey;

pub(crate) const NOTES: &str = "refs/notes/mrml-ml-dsa-65-v1";
pub const DUAL_COMMIT_DOMAIN: &[u8] = b"mrml.git.ssh-signed-commit.v1";
pub const DUAL_NOTE_HEADER: &[u8] = b"MRML-GIT-ML-DSA-65-V1\n";

pub fn dual_commit_binding(commit: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DUAL_COMMIT_DOMAIN);
    hash.update(&[0]);
    hash.update(&(commit.len() as u64).to_be_bytes());
    hash.update(commit);
    hash.finalize()
}

fn verify_note(
    commit: &[u8],
    key: &[u8; ML_DSA_65_PUBLIC_KEY_BYTES],
    note: &[u8],
) -> Result<(), RepositoryError> {
    let signature = note
        .strip_prefix(DUAL_NOTE_HEADER)
        .ok_or(RepositoryError::Signing)?;
    if signature.len() != ML_DSA_65_SIGNATURE_BYTES {
        return Err(RepositoryError::Signing);
    }
    ml_dsa_65_verify(
        key,
        DUAL_COMMIT_DOMAIN,
        &dual_commit_binding(commit),
        signature,
    )
    .map_err(|_| RepositoryError::Signing)
}

impl Repository {
    pub fn verify_dual_commit(
        &self,
        id: ObjectId,
        ssh: &AllowedSigningKey,
        pq: &[u8; ML_DSA_65_PUBLIC_KEY_BYTES],
    ) -> Result<(), RepositoryError> {
        self.verify_dual_at(id, self.resolve_revision(NOTES)?, ssh, pq)
    }

    pub fn verify_dual_at(
        &self,
        id: ObjectId,
        tip: ObjectId,
        ssh: &AllowedSigningKey,
        pq: &[u8; ML_DSA_65_PUBLIC_KEY_BYTES],
    ) -> Result<(), RepositoryError> {
        let object = self.read_object(id)?;
        if object.kind != ObjectKind::Commit {
            return Err(RepositoryError::Signing);
        }
        verify_original(
            self.object_format(),
            &object.contents,
            &self.commit_proof_at(id, tip)?,
            ssh,
            pq,
        )
    }
    /// Locate the regular proof blob for one exact commit. This does not verify
    /// either signature or grant authority to publish or change a note.
    pub fn commit_proof_blob_id(
        &self,
        reference: &str,
        revision: &str,
    ) -> Result<ObjectId, RepositoryError> {
        if reference != NOTES && Some(reference) != NOTES.strip_prefix("refs/notes/") {
            return Err(RepositoryError::InvalidReference);
        }
        let id = ObjectId::parse_for(self.object_format(), revision)
            .ok_or(RepositoryError::InvalidReference)?;
        if self.read_object(id)?.kind != ObjectKind::Commit {
            return Err(RepositoryError::InvalidReference);
        }
        let tip = self.resolve_revision(NOTES)?;
        Ok(self.commit_proof_blob_at(id, tip)?.0)
    }


    pub(super) fn commit_proof_at(
        &self,
        id: ObjectId,
        tip: ObjectId,
    ) -> Result<mrml_runtime::Vector<u8>, RepositoryError> {
        Ok(self.commit_proof_blob_at(id, tip)?.1)
    }

    fn commit_proof_blob_at(
        &self,
        id: ObjectId,
        tip: ObjectId,
    ) -> Result<(ObjectId, mrml_runtime::Vector<u8>), RepositoryError> {
        let mut tree = self.read_commit(tip)?.tree;
        let hex = id.to_hex();
        let mut remaining = hex.as_str();
        loop {
            let node = self.read_object(tree)?;
            if node.kind != ObjectKind::Tree || remaining.is_empty() {
                return Err(RepositoryError::Signing);
            }
            let mut leaf = None;
            let mut child = None;
            for entry in parse_tree_with_format(&node.contents, self.object_format())? {
                if entry.name == remaining {
                    if entry.mode != 0o100644 || leaf.replace(entry.id).is_some() {
                        return Err(RepositoryError::Signing);
                    }
                } else if remaining.len() > 2 && entry.name == &remaining[..2] {
                    if entry.mode != 0o40000 || child.replace(entry.id).is_some() {
                        return Err(RepositoryError::Signing);
                    }
                }
            }
            match (leaf, child) {
                (Some(id), None) => {
                    let note = self.read_object(id)?;
                    if note.kind != ObjectKind::Blob {
                        return Err(RepositoryError::Signing);
                    }
                    return Ok((id, note.contents));
                }
                (None, Some(next)) => {
                    tree = next;
                    remaining = &remaining[2..];
                }
                (None, None) => return Err(RepositoryError::ReferenceMissing),
                _ => return Err(RepositoryError::Signing),
            }
        }
    }
}

pub(super) fn verify_original(
    format: crate::ObjectFormat,
    raw: &[u8],
    proof: &[u8],
    ssh: &AllowedSigningKey,
    pq: &[u8; ML_DSA_65_PUBLIC_KEY_BYTES],
) -> Result<(), RepositoryError> {
    if !matches!(ssh, AllowedSigningKey::Ed25519(_)) {
        return Err(RepositoryError::Signing);
    }
    let (payload, armor) = split_commit_signature(raw, format, GitSignatureFormat::Ssh)?;
    ssh.verify_git(&payload, &armor)
        .map_err(|_| RepositoryError::Signing)?;
    verify_note(raw, pq, proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_crypto::{ML_DSA_65_SECRET_KEY_BYTES, ml_dsa_65_keygen, ml_dsa_65_sign};
    use mrml_runtime::Vector;

    #[test]
    fn note_requires_exact_signed_bytes_and_the_selected_key() {
        let commit = b"tree fixture\ngpgsig fixture SSH signature\n\nmessage\n";
        let mut key = [0; ML_DSA_65_PUBLIC_KEY_BYTES];
        let mut secret = [0; ML_DSA_65_SECRET_KEY_BYTES];
        ml_dsa_65_keygen(&[5; 32], &mut key, &mut secret).unwrap();
        let mut sig = [0; ML_DSA_65_SIGNATURE_BYTES];
        ml_dsa_65_sign(
            &secret,
            DUAL_COMMIT_DOMAIN,
            &dual_commit_binding(commit),
            &[9; 32],
            &mut sig,
        )
        .unwrap();
        let mut note: Vector<u8> = DUAL_NOTE_HEADER.iter().copied().collect();
        note.extend(sig);
        assert!(verify_note(commit, &key, &note).is_ok());
        assert!(verify_note(b"another signed commit", &key, &note).is_err());
        assert!(verify_note(commit, &key, &[]).is_err());
        assert!(verify_note(commit, &key, &note[1..]).is_err());
        ml_dsa_65_keygen(&[6; 32], &mut key, &mut secret).unwrap();
        assert!(verify_note(commit, &key, &note).is_err());
    }
}
