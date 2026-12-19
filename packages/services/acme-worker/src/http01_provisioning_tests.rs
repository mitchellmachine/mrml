//! Socket-free fixture provisioning. The registry and its owner exist only in tests.

extern crate std;

use super::{
    AcmeIdentifier, ChallengeError, ChallengeKind, ChallengePublicationRequest, ChallengePublisher,
    DnsIdentifier, JwkThumbprint, LocalHttp01PublisherError, LocalHttp01Worker,
    LocalHttp01WorkerError, PublicationReceipt, PublicationState, Sha256,
    publication_binding_digest, tests,
};
use mrml_acme::{
    AccountCreateBuffers, AccountLifecycle, AccountPolicy, AuthorizationState, CaClass,
    ChallengeLifecycle, DeterministicAcmeAuthority, FirstPartyRsaJwsVerifier, LocalAuthorityState,
    MAX_ACME_PAYLOAD_BYTES, MAX_DIRECTORY_BYTES, MAX_JWS_REQUEST_BYTES, MAX_KEY_AUTHORIZATION,
    OrderCreateBuffers, OwnerTermsApproval, account_contacts_digest, execute_prepared_account_create,
    execute_prepared_order_create, fetch_authorization, prepare_order_creation,
    trigger_published_challenge,
};
use mrml_certificate::AccountRsaSigningKey;

use mrml_certificate::{
    RSA3072_SIGNATURE_BYTES, Rsa3072ProviderError, Rsa3072SigningProvider,
    TemporaryRsa3072SigningProvider,
};

const PUBLIC_EXPONENT: &[u8] = &[1, 0, 1];

#[path = "../../certificate/src/rsa_signer/test_key.rs"]
mod test_key;

mod provisioning {
    use super::{
        AcmeIdentifier, ChallengeError, ChallengeKind, ChallengePublicationRequest,
        ChallengePublisher, DnsIdentifier, JwkThumbprint, MAX_KEY_AUTHORIZATION, PublicationReceipt,
        PublicationState, Sha256, publication_binding_digest,
    };
    use core::cell::Cell;
    use mrml_acme::{validate_http01_identifier_request, write_key_authorization};
    use super::std::{rc::Rc, vec::Vec};

    pub(super) struct Owner {
        registry: Rc<Registry>,
        host: DnsIdentifier,
    }

    pub(super) struct Publisher {
        registry: Rc<Registry>,
    }

    pub(super) struct Admission<'a> {
        publisher: &'a Publisher,
        generation: u64,
    }

    // Both values are fixture-only inputs to the read-only recovery decision.
    pub(super) struct RecoveredActivation {
        pub(super) request: ChallengePublicationRequest,
        pub(super) receipt: PublicationReceipt,
    }

    pub(super) struct PublicationObservation<'a> {
        registry: &'a Rc<Registry>,
        policy_generation: u64,
        order: Order,
    }

    struct Registry {
        generation: Cell<u64>,
        order: Cell<Option<Order>>,
    }

    #[derive(Clone, Copy)]
    struct Order {
        request: ChallengePublicationRequest,
        receipt: PublicationReceipt,
        state: Option<PublicationState>,
        key_authorization: [u8; MAX_KEY_AUTHORIZATION],
        length: usize,
    }

    pub(super) fn provision(host: DnsIdentifier, generation: u64) -> (Owner, Publisher) {
        let registry = Rc::new(Registry {
            generation: Cell::new(generation),
            order: Cell::new(None),
        });
        (
            Owner {
                registry: Rc::clone(&registry),
                host,
            },
            Publisher { registry },
        )
    }

    impl Owner {
        pub(super) fn admit<'a>(&self, publisher: &'a Publisher) -> Option<Admission<'a>> {
            Rc::ptr_eq(&self.registry, &publisher.registry).then(|| Admission {
                publisher,
                generation: self.registry.generation.get(),
            })
        }

        pub(super) fn approve_order(
            &self,
            request: ChallengePublicationRequest,
            account: JwkThumbprint,
        ) -> Result<(), ChallengeError> {
            let generation = self.registry.generation.get();
            if request.identifier != AcmeIdentifier::Dns(self.host)
                || request.kind != ChallengeKind::Http01
                || request.publisher_policy_generation != generation
                || self.registry.order.get().is_some()
            {
                return Err(ChallengeError::WrongPublisher);
            }
            let mut key_authorization = [0; MAX_KEY_AUTHORIZATION];
            let length = write_key_authorization(&request.token, account, &mut key_authorization)?;
            if Sha256::digest(&key_authorization[..length]) != request.key_authorization_digest {
                return Err(ChallengeError::ReceiptMismatch);
            }
            let receipt = PublicationReceipt {
                challenge_generation: request.challenge_generation,
                publisher_generation: generation,
                binding_digest: publication_binding_digest(&request),
                kind: request.kind,
            };
            self.registry.order.set(Some(Order {
                request,
                receipt,
                state: None,
                key_authorization,
                length,
            }));
            Ok(())
        }

        pub(super) fn narrow_prepared_receipt(
            &self,
            scope: Option<&Admission<'_>>,
            request: ChallengePublicationRequest,
            receipt: PublicationReceipt,
        ) -> Result<PublicationReceipt, ChallengeError> {
            let scope = scope.ok_or(ChallengeError::WrongPublisher)?;
            if !Rc::ptr_eq(&self.registry, &scope.publisher.registry)
                || request.identifier != AcmeIdentifier::Dns(self.host)
                || request.kind != ChallengeKind::Http01
            {
                return Err(ChallengeError::WrongPublisher);
            }
            scope.require_current()?;
            if request.publisher_policy_generation != scope.generation
                || receipt.publisher_generation != scope.generation
            {
                return Err(ChallengeError::StaleGeneration);
            }
            let retained = scope.order_for(receipt)?;
            if retained.request != request
                || retained.receipt.binding_digest != publication_binding_digest(&request)
            {
                return Err(ChallengeError::ReceiptMismatch);
            }
            if retained.state != Some(PublicationState::Prepared) {
                return Err(ChallengeError::InvalidState);
            }
            Ok(retained.receipt)
        }

        pub(super) fn reconcile_activation(
            &self,
            recovered: &RecoveredActivation,
            observation: Option<PublicationObservation<'_>>,
            now: u64,
        ) -> Option<PublicationReceipt> {
            let observation = observation?;
            let expected = recovered.request;
            let current_generation = self.registry.generation.get();
            let current_order = self.registry.order.get()?;
            if !Rc::ptr_eq(&self.registry, observation.registry)
                || current_order.receipt != recovered.receipt
                || current_order.state != Some(PublicationState::Active)
                || observation.policy_generation != current_generation
                || expected.publisher_policy_generation != current_generation
                || recovered.receipt.publisher_generation != current_generation
                || observation.order.receipt != recovered.receipt
                || observation.order.request != expected
                || recovered.receipt.binding_digest != publication_binding_digest(&expected)
                || observation.order.state != Some(PublicationState::Active)
                || !(expected.not_before_unix..expected.expires_unix).contains(&now)
            {
                return None;
            }
            Some(recovered.receipt)
        }

        pub(super) fn advance_generation(&self, generation: u64) {
            assert!(generation > self.registry.generation.get());
            self.registry.generation.set(generation);
        }
    }

    impl Publisher {
        pub(super) fn observe(&self) -> Option<PublicationObservation<'_>> {
            Some(PublicationObservation {
                registry: &self.registry,
                policy_generation: self.registry.generation.get(),
                order: self.registry.order.get()?,
            })
        }

        pub(super) fn response(&self, request: &[u8], now: u64) -> Option<Vec<u8>> {
            let order = self.registry.order.get()?;
            if order.state != Some(PublicationState::Active)
                || order.receipt.publisher_generation != self.registry.generation.get()
                || now < order.request.not_before_unix
                || now >= order.request.expires_unix
            {
                return None;
            }
            validate_http01_identifier_request(
                request,
                &order.request.identifier,
                &order.request.token,
            )
            .ok()?;
            Some(order.key_authorization[..order.length].to_vec())
        }
    }

    impl Admission<'_> {
        fn require_current(&self) -> Result<(), ChallengeError> {
            if self.generation != self.publisher.registry.generation.get() {
                return Err(ChallengeError::StaleGeneration);
            }
            Ok(())
        }

        fn order_for(&self, receipt: PublicationReceipt) -> Result<Order, ChallengeError> {
            self.publisher
                .registry
                .order
                .get()
                .filter(|order| order.receipt == receipt)
                .ok_or(ChallengeError::ReceiptMismatch)
        }

        fn transition(
            &self,
            receipt: PublicationReceipt,
            from: PublicationState,
            to: PublicationState,
        ) -> Result<(), ChallengeError> {
            let mut order = self.order_for(receipt)?;
            if order.state != Some(from) {
                return Err(ChallengeError::InvalidState);
            }
            order.state = Some(to);
            self.publisher.registry.order.set(Some(order));
            Ok(())
        }
    }

    impl ChallengePublisher for Admission<'_> {
        fn prepare(
            &mut self,
            request: ChallengePublicationRequest,
        ) -> Result<PublicationReceipt, ChallengeError> {
            self.require_current()?;
            let mut order = self.publisher.registry.order.get().ok_or(ChallengeError::WrongPublisher)?;
            if order.receipt.publisher_generation != self.generation {
                return Err(ChallengeError::StaleGeneration);
            }
            if order.request != request {
                return Err(ChallengeError::ReceiptMismatch);
            }
            if order.state.is_some() {
                return Err(ChallengeError::InvalidState);
            }
            order.state = Some(PublicationState::Prepared);
            self.publisher.registry.order.set(Some(order));
            Ok(order.receipt)
        }

        fn activate(&mut self, receipt: PublicationReceipt) -> Result<(), ChallengeError> {
            self.require_current()?;
            if receipt.publisher_generation != self.generation {
                return Err(ChallengeError::StaleGeneration);
            }
            self.transition(receipt, PublicationState::Prepared, PublicationState::Active)
        }

        fn prepare_removal(
            &mut self,
            receipt: PublicationReceipt,
        ) -> Result<PublicationReceipt, ChallengeError> {
            self.transition(receipt, PublicationState::Active, PublicationState::RemovalPrepared)?;
            Ok(receipt)
        }

        fn commit_removal(&mut self, receipt: PublicationReceipt) -> Result<(), ChallengeError> {
            self.transition(receipt, PublicationState::RemovalPrepared, PublicationState::Removed)
        }

        fn authoritative_state(
            &mut self,
            receipt: PublicationReceipt,
        ) -> Result<PublicationState, ChallengeError> {
            self.order_for(receipt)?.state.ok_or(ChallengeError::InvalidState)
        }
    }
}

const REQUEST: &[u8] = b"GET /.well-known/acme-challenge/local-token HTTP/1.1\r\nHost: git.example\r\n\r\n";

#[test]
fn admitted_fixture_publisher_completes_signed_http01_order_and_retirement() {
    let config = tests::local_http01_config();
    let hostname = config.identifiers[0].unwrap();
    let (owner, publisher) = provisioning::provision(hostname, config.policy_generation);
    let (other_owner, _) = provisioning::provision(hostname, config.policy_generation);
    let mut wrong = other_owner.admit(&publisher);
    assert!(wrong.is_none());
    let mut admission = owner.admit(&publisher).unwrap();
    let key = test_key::fixture_key(0);
    let public = key.public;
    let mut signer = AccountRsaSigningKey::new(public, key, config.directory_generation, 0).unwrap();
    let mut authority = DeterministicAcmeAuthority::new(FirstPartyRsaJwsVerifier, public);
    let mut response = [0xa5; MAX_DIRECTORY_BYTES];
    assert_eq!(
        LocalHttp01Worker::start(
            &config,
            wrong.as_mut().map(|value| value as &mut dyn ChallengePublisher),
            &mut authority,
            &mut response,
        )
        .err(),
        Some(LocalHttp01WorkerError::Publisher(
            LocalHttp01PublisherError::PublisherUnavailable
        ))
    );
    assert!(response.iter().all(|byte| *byte == 0xa5));

    let mut worker =
        LocalHttp01Worker::start(&config, Some(&mut admission), &mut authority, &mut response)
            .unwrap();
    let mut jws = [0; MAX_JWS_REQUEST_BYTES];
    let mut payload = [0; MAX_ACME_PAYLOAD_BYTES];
    let mut resources = [None];
    let identifiers = [AcmeIdentifier::Dns(hostname)];
    let (directory, exchange, authority) = worker.acme();
    let terms = OwnerTermsApproval::new(
        directory.generation,
        directory.terms_of_service.as_ref().unwrap(),
        b"synthetic test terms",
    );
    let policy = AccountPolicy {
        ca_class: CaClass::Staging,
        policy_generation: config.policy_generation,
        contact_digest: account_contacts_digest(&[]).unwrap(),
    };
    let (mut account, prepared) =
        AccountLifecycle::prepare_create(directory, policy, &public, Some(&terms), false).unwrap();
    execute_prepared_account_create(
        &mut account,
        prepared,
        directory,
        &[],
        None,
        &public,
        exchange,
        authority,
        &mut signer,
        AccountCreateBuffers {
            payload: &mut payload,
            response: &mut response,
            jws: &mut jws,
        },
    )
    .unwrap_or_else(|_| panic!("signed fixture account creation failed"));
    signer.authorize_generation(directory.generation, account.generation);
    let prepared = prepare_order_creation(
        directory, &account, &identifiers, &config.certificate_profile,
        None, 200, config.order_retry_limit, false, &mut payload,
    )
    .unwrap();
    let mut order = execute_prepared_order_create(
        prepared, directory, &account, &identifiers, config.certificate_profile,
        None, false, 150, exchange, authority, &mut signer,
        OrderCreateBuffers {
            payload: &mut payload,
            response: &mut response,
            jws: &mut jws,
            authorizations: &mut resources,
        },
    )
    .unwrap_or_else(|_| panic!("signed fixture order creation failed"));
    let resource = resources[0].unwrap();
    let authorization = fetch_authorization(
        resource, identifiers[0], Some(ChallengeKind::Http01), 1, 150, directory, &account,
        &mut order, exchange, authority, &mut signer, &mut response, &mut jws,
    )
    .unwrap_or_else(|_| panic!("signed fixture authorization fetch failed"));
    assert!(authorization.status == AuthorizationState::Pending);
    let challenge = *authorization.challenges().next().unwrap();
    let mut lifecycle = ChallengeLifecycle::new(
        3, &order.order_url, &resource.url, identifiers[0], challenge.kind, challenge.token,
        account.key, 100, 200, config.policy_generation,
    )
    .unwrap();

    assert!(publisher.response(REQUEST, 150).is_none());
    assert_eq!(
        lifecycle.publish(&mut worker.bind_publication(lifecycle.request).unwrap()).err(),
        Some(ChallengeError::WrongPublisher)
    );
    let other_host = ChallengePublicationRequest {
        identifier: AcmeIdentifier::Dns(DnsIdentifier::parse("other.example", false).unwrap()),
        ..lifecycle.request
    };
    assert_eq!(
        owner.approve_order(other_host, account.key),
        Err(ChallengeError::WrongPublisher)
    );
    owner.approve_order(lifecycle.request, account.key).unwrap();
    let other_order = ChallengePublicationRequest {
        order_url_digest: [0x5a; 32],
        ..lifecycle.request
    };
    assert_eq!(
        worker.bind_publication(other_order).unwrap().prepare(other_order).err(),
        Some(ChallengeError::ReceiptMismatch)
    );
    let receipt = lifecycle.publish(&mut worker.bind_publication(lifecycle.request).unwrap()).unwrap();
    let mut expected = [0; MAX_KEY_AUTHORIZATION];
    let length = mrml_acme::write_key_authorization(&challenge.token, account.key, &mut expected).unwrap();
    assert_eq!(publisher.response(REQUEST, 150).as_deref(), Some(&expected[..length]));
    assert!(publisher.response(b"GET /.well-known/acme-challenge/local-token HTTP/1.1\r\nHost: other.example\r\n\r\n", 150).is_none());

    let (directory, exchange, authority) = worker.acme();
    assert_eq!(authority.state(), LocalAuthorityState::OrderPending);
    trigger_published_challenge(
        resource, challenge, &lifecycle, 150, directory, &account, &order, exchange, authority,
        &mut signer, &mut response, &mut jws,
    )
    .unwrap_or_else(|_| panic!("signed fixture challenge trigger failed"));
    assert_eq!(authority.state(), LocalAuthorityState::AuthorizationValid);
    lifecycle.remove(&mut admission).unwrap();
    assert_eq!(admission.authoritative_state(receipt), Ok(PublicationState::Removed));
    assert!(publisher.response(REQUEST, 150).is_none());
    assert_eq!(lifecycle.require_active(150).err(), Some(ChallengeError::InvalidState));
}

#[test]
fn active_http01_publisher_refuses_non_get_without_changing_verification_bytes() {
    let config = tests::local_http01_config();
    let mut lifecycle = tests::local_http01_lifecycle(&config);
    let account = JwkThumbprint([9; 32]);
    let generation = config.policy_generation;
    lifecycle.request.publisher_policy_generation = generation;
    let (owner, publisher) = provisioning::provision(config.identifiers[0].unwrap(), generation);
    owner.approve_order(lifecycle.request, account).unwrap();
    let mut admission = owner.admit(&publisher).unwrap();
    let receipt = lifecycle.publish(&mut admission).unwrap();
    let now = 150;

    let mut expected = [0; MAX_KEY_AUTHORIZATION];
    let len = mrml_acme::write_key_authorization(
        &lifecycle.request.token, account, &mut expected,
    ).unwrap();
    assert_eq!(publisher.response(REQUEST, now).as_deref(), Some(&expected[..len]));

    let request_suffix = REQUEST.strip_prefix(b"GET ").unwrap();
    for method in [b"HEAD ".as_slice(), b"POST ".as_slice(), b"OPTIONS ".as_slice()] {
        let mut request = std::vec::Vec::from(method);
        request.extend_from_slice(request_suffix);
        assert_eq!(
            mrml_acme::validate_http01_identifier_request(
                &request, &lifecycle.request.identifier, &lifecycle.request.token,
            ),
            Err(mrml_acme::Http01Error::WrongMethod),
        );
        assert!(publisher.response(&request, now).is_none());
    }

    let service = b"GET /service HTTP/1.1\r\nHost: git.example\r\n\r\n";
    assert!(publisher.response(service, now).is_none());
    assert_eq!(admission.authoritative_state(receipt), Ok(PublicationState::Active));
    assert_eq!(publisher.response(REQUEST, now).as_deref(), Some(&expected[..len]));
}

#[test]
fn fixture_publisher_refuses_superseded_admission_and_order_record() {
    let config = tests::local_http01_config();
    let mut lifecycle = tests::local_http01_lifecycle(&config);
    lifecycle.request.publisher_policy_generation = config.policy_generation;
    let (owner, publisher) =
        provisioning::provision(config.identifiers[0].unwrap(), config.policy_generation);
    let mut stale = owner.admit(&publisher).unwrap();
    owner.approve_order(lifecycle.request, JwkThumbprint([9; 32])).unwrap();
    let prepared = stale.prepare(lifecycle.request).unwrap();
    owner.advance_generation(config.policy_generation + 1);
    assert_eq!(lifecycle.publish(&mut stale).err(), Some(ChallengeError::StaleGeneration));
    let mut current = owner.admit(&publisher).unwrap();
    assert_eq!(current.activate(prepared), Err(ChallengeError::StaleGeneration));
    assert_eq!(lifecycle.publish(&mut current).err(), Some(ChallengeError::StaleGeneration));
    assert!(publisher.response(REQUEST, 150).is_none());
}

#[test]
fn active_http01_reply_stops_only_for_the_superseded_owner() {
    let config = tests::local_http01_config();
    let host = config.identifiers[0].unwrap();
    let generation = config.policy_generation;
    let account = JwkThumbprint([9; 32]);
    let mut lifecycle = tests::local_http01_lifecycle(&config);
    lifecycle.request.publisher_policy_generation = generation;
    let mut neighbor_lifecycle = tests::local_http01_lifecycle(&config);
    neighbor_lifecycle.request.publisher_policy_generation = generation;

    let (owner, publisher) = provisioning::provision(host, generation);
    owner.approve_order(lifecycle.request, account).unwrap();
    let mut admitted = owner.admit(&publisher).unwrap();
    let receipt = lifecycle.publish(&mut admitted).unwrap();

    let (neighbor_owner, neighbor) = provisioning::provision(host, generation);
    neighbor_owner.approve_order(neighbor_lifecycle.request, account).unwrap();
    let mut neighbor_admitted = neighbor_owner.admit(&neighbor).unwrap();
    let neighbor_receipt = neighbor_lifecycle.publish(&mut neighbor_admitted).unwrap();
    assert!(receipt == neighbor_receipt);

    let now = 150;
    let active_reply = publisher.response(REQUEST, now).unwrap();
    assert!(!active_reply.is_empty());
    assert!(neighbor.response(REQUEST, now).as_deref() == Some(active_reply.as_slice()));

    owner.advance_generation(generation + 1);

    assert!(publisher.response(REQUEST, now).is_none());
    assert!(neighbor.response(REQUEST, now).as_deref() == Some(active_reply.as_slice()));
}

#[test]
fn recovered_http01_activation_requires_matching_owner_request_and_current_policy() {
    use provisioning::RecoveredActivation;

    let config = tests::local_http01_config();
    let host = config.identifiers[0].unwrap();
    let generation = config.policy_generation;
    let account = JwkThumbprint([9; 32]);
    let mut request = tests::local_http01_lifecycle(&config).request;
    request.publisher_policy_generation = generation;

    let (owner, publisher) = provisioning::provision(host, generation);
    owner.approve_order(request, account).unwrap();
    let mut admitted = owner.admit(&publisher).unwrap();
    let receipt = admitted.prepare(request).unwrap();
    let recovered = RecoveredActivation { request, receipt };
    assert!(owner.reconcile_activation(&recovered, None, 150).is_none());
    assert!(
        owner
            .reconcile_activation(&recovered, publisher.observe(), 150)
            .is_none()
    );
    admitted.activate(receipt).unwrap();

    let (other_owner, other_publisher) = provisioning::provision(host, generation);
    other_owner.approve_order(request, account).unwrap();
    let mut other_admitted = other_owner.admit(&other_publisher).unwrap();
    let other_receipt = other_admitted.prepare(request).unwrap();
    assert!(receipt == other_receipt);
    other_admitted.activate(other_receipt).unwrap();
    assert!(
        other_owner.reconcile_activation(&recovered, other_publisher.observe(), 150)
            == Some(receipt)
    );
    assert!(
        owner
            .reconcile_activation(&recovered, other_publisher.observe(), 150)
            .is_none()
    );

    let other_request = ChallengePublicationRequest {
        order_url_digest: [0x5a; 32],
        ..request
    };
    let other_binding = RecoveredActivation {
        request: other_request,
        receipt: PublicationReceipt {
            binding_digest: publication_binding_digest(&other_request),
            ..receipt
        },
    };
    assert!(
        owner
            .reconcile_activation(&other_binding, publisher.observe(), 150)
            .is_none()
    );

    let prior_observation = publisher.observe();
    assert!(owner.reconcile_activation(&recovered, publisher.observe(), 150) == Some(receipt));
    assert!(
        owner
            .reconcile_activation(&recovered, publisher.observe(), request.expires_unix)
            .is_none()
    );

    owner.advance_generation(generation + 1);
    assert!(
        owner
            .reconcile_activation(&recovered, prior_observation, 150)
            .is_none()
    );
    assert!(
        owner
            .reconcile_activation(&recovered, publisher.observe(), 150)
            .is_none()
    );
}

#[test]
fn recovered_http01_activation_refuses_active_observation_after_retirement() {
    let config = tests::local_http01_config();
    let mut lifecycle = tests::local_http01_lifecycle(&config);
    let generation = config.policy_generation;
    lifecycle.request.publisher_policy_generation = generation;

    let (owner, publisher) = provisioning::provision(config.identifiers[0].unwrap(), generation);
    owner.approve_order(lifecycle.request, JwkThumbprint([9; 32])).unwrap();
    let mut admitted = owner.admit(&publisher).unwrap();
    let receipt = lifecycle.publish(&mut admitted).unwrap();
    let recovered = provisioning::RecoveredActivation {
        request: lifecycle.request,
        receipt,
    };
    assert!(owner.reconcile_activation(&recovered, publisher.observe(), 150) == Some(receipt));
    let active_observation = publisher.observe();

    lifecycle.remove(&mut admitted).unwrap();
    assert_eq!(admitted.authoritative_state(receipt), Ok(PublicationState::Removed));
    assert!(owner.reconcile_activation(&recovered, active_observation, 150).is_none());
}

#[test]
fn preadmitted_fixture_scope_narrows_to_exact_prepared_receipt() {
    let config = tests::local_http01_config();
    let host = config.identifiers[0].unwrap();
    let generation = config.policy_generation;
    let mut request = tests::local_http01_lifecycle(&config).request;
    request.publisher_policy_generation = generation;
    let (owner, publisher) = provisioning::provision(host, generation);
    let scope = owner.admit(&publisher).unwrap();
    owner
        .approve_order(request, JwkThumbprint([9; 32]))
        .unwrap();

    let mut admitted = owner.admit(&publisher).unwrap();
    let receipt = admitted.prepare(request).unwrap();
    assert!(
        owner
            .narrow_prepared_receipt(Some(&scope), request, receipt)
            .unwrap()
            == receipt
    );
    assert_eq!(
        owner.narrow_prepared_receipt(None, request, receipt).err(),
        Some(ChallengeError::WrongPublisher)
    );

    let different_host = ChallengePublicationRequest {
        identifier: AcmeIdentifier::Dns(DnsIdentifier::parse("other.example", false).unwrap()),
        ..request
    };
    assert_eq!(
        owner
            .narrow_prepared_receipt(Some(&scope), different_host, receipt)
            .err(),
        Some(ChallengeError::WrongPublisher)
    );

    let different_order = ChallengePublicationRequest {
        order_url_digest: [0x5a; 32],
        ..request
    };
    assert_eq!(
        owner
            .narrow_prepared_receipt(Some(&scope), different_order, receipt)
            .err(),
        Some(ChallengeError::ReceiptMismatch)
    );
    let unrelated_receipt = PublicationReceipt {
        binding_digest: publication_binding_digest(&different_order),
        ..receipt
    };
    assert_eq!(
        owner
            .narrow_prepared_receipt(Some(&scope), different_order, unrelated_receipt)
            .err(),
        Some(ChallengeError::ReceiptMismatch)
    );
    assert_eq!(
        admitted.authoritative_state(receipt),
        Ok(PublicationState::Prepared)
    );

    owner.advance_generation(generation + 1);
    assert_eq!(
        owner
            .narrow_prepared_receipt(Some(&scope), request, receipt)
            .err(),
        Some(ChallengeError::StaleGeneration)
    );
    let current_scope = owner.admit(&publisher).unwrap();
    assert_eq!(
        owner
            .narrow_prepared_receipt(Some(&current_scope), request, receipt)
            .err(),
        Some(ChallengeError::StaleGeneration)
    );
}
