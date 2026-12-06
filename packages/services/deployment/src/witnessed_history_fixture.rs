//! Offline evaluation of a bounded public release-history suffix.
//! The caller must supply a previously authenticated head and an independently
//! selected witness roster. This fixture has no store, issuer or update route.
use mrml_crypto::{Sha3_512, ed25519_verify};

type Digest = [u8; 64];
const MAX_SUFFIX_ENTRIES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Head {
    pub(super) index: u64,
    pub(super) digest: Digest,
}

pub(super) fn append(scope: &Digest, mut prior: Head, suffix: &[Digest]) -> Option<Head> {
    if suffix.is_empty() || suffix.len() > MAX_SUFFIX_ENTRIES {
        return None;
    }
    for statement in suffix {
        let index = prior.index.checked_add(1)?;
        let mut hash = Sha3_512::new();
        hash.update(b"MRML fixture update history link v1\0");
        hash.update(scope);
        hash.update(&index.to_be_bytes());
        hash.update(&prior.digest);
        hash.update(statement);
        prior = Head { index, digest: hash.finalize() };
    }
    Some(prior)
}

pub(super) fn witness_message(scope: &Digest, head: Head) -> Digest {
    let mut hash = Sha3_512::new();
    hash.update(b"MRML fixture update witness head v1\0");
    hash.update(scope);
    hash.update(&head.index.to_be_bytes());
    hash.update(&head.digest);
    hash.finalize()
}

pub(super) struct WitnessPolicy {
    pub(super) scope: Digest,
    pub(super) statement_key: [u8; 32],
    pub(super) witness_keys: [[u8; 32]; 2],
}

impl WitnessPolicy {
    pub(super) fn verify_extension(
        &self,
        retained: Head,
        suffix: &[Digest],
        expected_statement: &Digest,
        signatures: &[[u8; 64]; 2],
    ) -> Option<Head> {
        if self.witness_keys[0] == self.witness_keys[1]
            || self.witness_keys.contains(&self.statement_key)
            || suffix.last() != Some(expected_statement)
        {
            return None;
        }
        let head = append(&self.scope, retained, suffix)?;
        let message = witness_message(&self.scope, head);
        for (key, signature) in self.witness_keys.iter().zip(signatures) {
            if !ed25519_verify(key, &message, signature) {
                return None;
            }
        }
        Some(head)
    }
}

#[test]
fn exact_retained_head_and_candidate_need_two_distinct_witness_signatures() {
    use mrml_crypto::{ed25519_public, ed25519_sign};
    let witness_seeds = [[0x31; 32], [0x32; 32]];
    let policy = WitnessPolicy {
        scope: Sha3_512::digest(b"disposable stable release history"),
        statement_key: ed25519_public(&[0x33; 32]),
        witness_keys: witness_seeds.map(|seed| ed25519_public(&seed)),
    };
    let retained = Head { index: 12, digest: Sha3_512::digest(b"previous accepted fixture head") };
    let suffix = [Sha3_512::digest(b"intervening statement"), Sha3_512::digest(b"candidate statement")];
    let candidate = suffix[1];
    let head = append(&policy.scope, retained, &suffix).unwrap();
    let message = witness_message(&policy.scope, head);
    let signatures = witness_seeds.map(|seed| ed25519_sign(&seed, &message));

    assert_eq!(policy.verify_extension(retained, &suffix, &candidate, &signatures), Some(head));
    assert_eq!(head.index, 14);
    assert!(policy.verify_extension(retained, &suffix, &suffix[0], &signatures).is_none());
    for prior in [Head { index: 11, ..retained }, Head { digest: [0x10; 64], ..retained }] {
        assert!(policy.verify_extension(prior, &suffix, &candidate, &signatures).is_none());
    }
    for alternative in [&[][..], &suffix[1..], &[[0x55; 64], candidate]] {
        assert!(policy.verify_extension(retained, alternative, &candidate, &signatures).is_none());
    }
    for keys in [
        [policy.witness_keys[0]; 2],
        [policy.witness_keys[0], policy.statement_key],
        [policy.witness_keys[0], ed25519_public(&[0x34; 32])],
    ] {
        let wrong_policy = WitnessPolicy { witness_keys: keys, ..policy };
        assert!(wrong_policy.verify_extension(retained, &suffix, &candidate, &signatures).is_none());
    }
    let wrong_scope = WitnessPolicy { scope: [0x55; 64], ..policy };
    assert!(wrong_scope.verify_extension(retained, &suffix, &candidate, &signatures).is_none());
    let duplicate = [signatures[0]; 2];
    assert!(policy.verify_extension(retained, &suffix, &candidate, &duplicate).is_none());
    assert!(append(&policy.scope, retained, &[candidate; MAX_SUFFIX_ENTRIES + 1]).is_none());
    assert!(append(&policy.scope, Head { index: u64::MAX, ..retained }, &suffix).is_none());
}
