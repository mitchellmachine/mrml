//! Private fixture decision logic. Never linked into Runtime or Git.
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelativeOpen {
    HeldId(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Exact(u64),
    Inconclusive(Reason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Incomplete,
    Budget,
    Inconsistent,
    ReadError(i32),
    InvalidEvidence,
}

pub struct Scan {
    remaining: usize,
    exact: Option<u64>,
    failure: Option<Reason>,
}

impl Scan {
    pub fn new(limit: usize) -> Self {
        Self { remaining: limit, exact: None, failure: None }
    }

    pub fn record(&mut self, exact_identity: Option<u64>) {
        if self.failure.is_some() {
            return;
        }
        if self.remaining == 0 {
            self.fail(Reason::Budget);
            return;
        }
        self.remaining -= 1;
        if let Some(id) = exact_identity {
            if id == 0 || self.exact.is_some() {
                self.fail(Reason::Inconsistent);
            } else {
                self.exact = Some(id);
            }
        }
    }

    pub fn fail(&mut self, reason: Reason) {
        self.failure.get_or_insert(reason);
    }

    pub fn finish(self, terminal: bool, opened: RelativeOpen) -> Observation {
        if let Some(reason) = self.failure {
            return Observation::Inconclusive(reason);
        }
        if !terminal {
            return Observation::Inconclusive(Reason::Incomplete);
        }
        match (opened, self.exact) {
            (RelativeOpen::HeldId(held), Some(id)) if held == id => Observation::Exact(held),
            _ => Observation::Inconclusive(Reason::Inconsistent),
        }
    }
}
