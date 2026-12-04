use mrml_crypto::Sha256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Scope<'a> {
    pub(crate) mirrors: [&'a str; 2],
    pub(crate) git_ref: &'a str,
    // Independently selected cadence owner and commit/log signer roots.
    pub(crate) pins: [[u8; 32]; 4],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Record<'a> {
    pub(crate) scope: Scope<'a>,
    pub(crate) clock_floor: u64,
    pub(crate) generation: u64,
    pub(crate) digest: [u8; 32],
}
impl Scope<'_> {
    pub(crate) fn commitment(self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"MRML cadence checkpoint scope v1\0");
        for field in [self.mirrors[0], self.mirrors[1], self.git_ref] {
            hash.update(&(field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        for pin in self.pins {
            hash.update(&pin);
        }
        hash.finalize()
    }
}
impl<'a> Record<'a> {
    pub(crate) fn encode(self) -> [u8; 88] {
        let mut wire = [0; 88];
        wire[..8].copy_from_slice(b"MRCAD001");
        wire[8..40].copy_from_slice(&self.scope.commitment());
        wire[40..48].copy_from_slice(&self.generation.to_be_bytes());
        wire[48..80].copy_from_slice(&self.digest);
        wire[80..].copy_from_slice(&self.clock_floor.to_be_bytes());
        wire
    }
    pub(crate) fn decode(bytes: &[u8], scope: Scope<'a>) -> Option<Self> {
        let wire: &[u8; 88] = bytes.try_into().ok()?;
        if &wire[..8] != b"MRCAD001" || wire[8..40] != scope.commitment() {
            return None;
        }
        Some(Self {
            scope,
            generation: u64::from_be_bytes(wire[40..48].try_into().ok()?),
            digest: wire[48..80].try_into().ok()?,
            clock_floor: u64::from_be_bytes(wire[80..].try_into().ok()?),
        })
    }
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Advanced,
    Conflict,
    FreshnessUnknown,
}

// Storage must authenticate the scoped read and perform the comparison and durable
// replacement atomically. An indeterminate recovery is an error, never success.
pub(crate) trait OwnerCheckpointStore {
    fn read_authenticated(&self, scope: [u8; 32]) -> Result<Option<[u8; 88]>, ()>;
    fn compare_and_advance(
        &mut self,
        scope: [u8; 32],
        expected: [u8; 88],
        successor: [u8; 88],
    ) -> Result<bool, ()>;
}

// Called only after historical verification and independent successor validation.
// This outcome concerns checkpoint advancement only.
pub(crate) fn advance(
    store: Option<&mut dyn OwnerCheckpointStore>,
    expected: Record<'_>,
    verified_scope: Scope<'_>,
    verified_digest: [u8; 32],
) -> Outcome {
    let Some(store) = store else {
        return Outcome::FreshnessUnknown;
    };
    let scope = verified_scope.commitment();
    let Ok(Some(current)) = store.read_authenticated(scope) else {
        return Outcome::FreshnessUnknown;
    };
    if Record::decode(&current, verified_scope) != Some(expected) {
        return Outcome::Conflict;
    }
    let Some(generation) = expected.generation.checked_add(1) else {
        return Outcome::Conflict;
    };
    let successor = Record {
        generation,
        digest: verified_digest,
        ..expected
    }
    .encode();
    match store.compare_and_advance(scope, current, successor) {
        Ok(true) => Outcome::Advanced,
        Ok(false) => Outcome::Conflict,
        Err(()) => Outcome::FreshnessUnknown,
    }
}
