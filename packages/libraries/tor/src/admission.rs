//! Exact correlation for an owner-issued circuit. The installed owner must
//! consume Network's one-use stopped decision and verify its original receipt
//! against the retained route and circuit before issuing an admission. The
//! stopped decision only confirms the control delivery.
//!
//! This module is independent of Network service and kernel receipt types.

use crate::wire::{RELAY_BODY_LEN, RelayMessage};
use crate::{
    CircuitTransport, Connect, ConsumerSlot, Destination, Error, ExitAddressFamily, Isolation,
    OutboundStream, OwnedCircuit,
};
use core::task::Poll;
use mrml_network_lease::circuit::CircuitScope;

pub(super) fn stream_request<T: Copy>(scope: CircuitScope<'_, T>) -> Result<Connect<'_, T>, Error> {
    Ok(Connect {
        destination: Destination::new(scope.host, scope.port)?,
        isolation: Isolation(scope.isolation),
        deadline: scope.deadline,
    })
}

/// The retained circuit adapter must check the current requester incarnation,
/// both directed endpoints and the exact operation under its custody.
pub trait ScopedCircuitTransport: CircuitTransport {
    fn authorizes_scope(&self, scope: &CircuitScope<'_, Self::Time>) -> bool;
}

/// One claim on the already-admitted circuit. A scope is only comparison
/// data. Only the fixture can issue an admission until an installed circuit
/// owner can verify Network's original receipt.
#[must_use = "keep the proof in owner custody until claim or retirement"]
pub struct OwnerAdmission<'a, C: ScopedCircuitTransport> {
    scope: CircuitScope<'a, C::Time>,
    reviewed_at: C::Time,
    circuit: Option<C>,
    closed: Option<Error>,
}

impl<'a, C: ScopedCircuitTransport> OwnerAdmission<'a, C> {
    #[cfg(test)]
    pub(super) fn fixture(
        scope: CircuitScope<'a, C::Time>,
        reviewed_at: C::Time,
        circuit: C,
    ) -> Self {
        Self {
            scope,
            reviewed_at,
            circuit: Some(circuit),
            closed: None,
        }
    }

    fn claim(&mut self, request: &Connect<'_, C::Time>) -> Result<OwnerCircuit<'a, C>, Error> {
        // CircuitScope carries host and port. Its authorization is default-only.
        if request.destination.exit_address_family() != ExitAddressFamily::Default {
            return Err(Error::Unauthorized);
        }
        if let Some(error) = self.closed {
            return Err(error);
        }
        let circuit = self.circuit.as_mut().ok_or(Error::Unavailable)?;
        let observed = if circuit.authorizes_scope(&self.scope) && circuit.authorizes(request) {
            circuit.now().and_then(|now| {
                if now < self.reviewed_at {
                    Err(Error::Clock)
                } else if now >= self.scope.deadline {
                    Err(Error::Deadline)
                } else {
                    Ok(now)
                }
            })
        } else {
            Err(Error::Unauthorized)
        };
        match observed {
            Ok(now) => Ok(OwnerCircuit {
                scope: self.scope,
                circuit: self.circuit.take().ok_or(Error::Unavailable)?,
                admitted_at: now,
            }),
            Err(error) => {
                // A failed current-authority or clock check is terminal. Keep
                // the handle in issuer custody for disposal.
                self.closed = Some(error);
                Err(error)
            }
        }
    }
}

/// The original circuit adapter stays with the exact scope through drain.
pub struct OwnerCircuit<'a, C: ScopedCircuitTransport> {
    scope: CircuitScope<'a, C::Time>,
    circuit: C,
    admitted_at: C::Time,
}

impl<C: ScopedCircuitTransport> CircuitTransport for OwnerCircuit<'_, C> {
    type Time = C::Time;

    fn authorizes(&self, request: &Connect<'_, Self::Time>) -> bool {
        request.destination.exit_address_family() == ExitAddressFamily::Default
            && request.destination.host() == self.scope.host
            && request.destination.port() == self.scope.port
            && request.isolation.0 == self.scope.isolation
            && request.deadline == self.scope.deadline
            && self.circuit.authorizes_scope(&self.scope)
            && self.circuit.authorizes(request)
    }

    fn now(&mut self) -> Result<Self::Time, Error> {
        if !self.circuit.authorizes_scope(&self.scope) {
            return Err(Error::Unauthorized);
        }
        let now = self.circuit.now()?;
        if now < self.admitted_at {
            return Err(Error::Clock);
        }
        Ok(now)
    }

    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error> {
        self.circuit.fill_entropy(output)
    }

    fn poll_send(
        &mut self,
        deadline: Self::Time,
        message: RelayMessage<'_>,
    ) -> Result<Poll<()>, Error> {
        self.circuit.poll_send(deadline, message)
    }

    fn poll_receive(
        &mut self,
        deadline: Self::Time,
        body: &mut [u8; RELAY_BODY_LEN],
    ) -> Result<Poll<()>, Error> {
        self.circuit.poll_receive(deadline, body)
    }

    fn fence(&mut self) {
        self.circuit.fence();
    }

    fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        self.circuit.poll_drain()
    }
}

impl ConsumerSlot<'_> {
    /// Claim the owner's exact circuit once. An absent proof is unavailable.
    /// The current owner scope authorizes the default DNS address-family policy.
    /// After an idle owner retires, obtain a fresh proof before reopening.
    /// A refused connection returns no stream to poll. Pending from
    /// [OutboundStream::poll_open] applies after a successful claim.
    /// This path has no allocator or alternate transport. A refused claim
    /// keeps the original handle in issuer custody.
    pub fn connect_owner<'s, 'r, C: ScopedCircuitTransport>(
        &'s self,
        expected: CircuitScope<'r, C::Time>,
        proof: Option<&mut OwnerAdmission<'r, C>>,
    ) -> Result<OutboundStream<'r, OwnedCircuit<'s, OwnerCircuit<'r, C>>>, Error> {
        let proof = proof.ok_or(Error::Unavailable)?;
        if expected != proof.scope {
            return Err(Error::Unauthorized);
        }
        self.connect(stream_request(proof.scope)?, |request| {
            proof.claim(&request)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consumer::tests::fixture_scope;

    struct FixtureCircuit(CircuitScope<'static, u64>);

    impl ScopedCircuitTransport for FixtureCircuit {
        fn authorizes_scope(&self, scope: &CircuitScope<'_, u64>) -> bool {
            self.0 == *scope
        }
    }

    impl CircuitTransport for FixtureCircuit {
        type Time = u64;

        fn authorizes(&self, _: &Connect<'_, u64>) -> bool {
            // Exercise the scoped adapter even if the underlying transport
            // independently accepts both DNS address-family policies.
            true
        }

        fn now(&mut self) -> Result<u64, Error> {
            Ok(2)
        }

        fn fill_entropy(&mut self, _: &mut [u8]) -> Result<(), Error> {
            unreachable!()
        }

        fn poll_send(&mut self, _: u64, _: RelayMessage<'_>) -> Result<Poll<()>, Error> {
            unreachable!()
        }

        fn poll_receive(
            &mut self,
            _: u64,
            _: &mut [u8; RELAY_BODY_LEN],
        ) -> Result<Poll<()>, Error> {
            unreachable!()
        }

        fn fence(&mut self) {
            unreachable!()
        }

        fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
            unreachable!()
        }
    }

    #[test]
    fn default_owner_scope_refuses_dns_opt_in_without_consuming_proof() {
        let scope = fixture_scope();
        let default = stream_request(scope).unwrap();
        let opt_in = Connect {
            destination: default
                .destination
                .with_exit_address_family(ExitAddressFamily::Ipv6Only)
                .unwrap(),
            ..default
        };
        let slot = ConsumerSlot::new(opt_in.destination, opt_in.isolation);
        let mut proof = OwnerAdmission::fixture(scope, 2, FixtureCircuit(scope));

        assert!(matches!(
            slot.connect_owner(scope, Some(&mut proof)),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(proof.claim(&opt_in), Err(Error::Unauthorized)));

        let circuit = proof.claim(&default).unwrap();
        assert!(circuit.authorizes(&default));
        assert!(!circuit.authorizes(&opt_in));
        assert!(matches!(proof.claim(&default), Err(Error::Unavailable)));
    }
}
