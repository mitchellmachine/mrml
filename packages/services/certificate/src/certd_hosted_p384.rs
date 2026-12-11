//! Owner-provisioned pre-issued P-384 identity. The ACME service retains
//! its separate RSA lifecycle. This process serves one immutable activation.

use super::{
    CERTD_PEER, GITD_CAPABILITY, GITD_PEER, GITD_SOCKET, GitdCertificateVerifyRequest,
    GitdIdentityPublication, certd_hosted_lifecycle, load_channel_capability,
    parse_generation_wait_request, parse_identity_name, serve_channel, write_generation_status,
};
use mrml_acme::DnsIdentifier;
use mrml_certificate::p384_provider::{
    HostedP384ProviderClient, MAX_P384_CERTIFICATE_VERIFY_SIGNATURE_BYTES, P384ProviderBinding,
    P384ProviderPeers,
};
use mrml_certificate::{
    CertdChannelOperation, CertdChannelPolicy, CertdChannelRole, CertdPeerIdentity, HostedSecret,
    PemCertificateChain, TlsIdentityId, TlsKeyIdentity, TlsSigningRoute, UnixCertdListener,
};
use mrml_crypto::Sha256;
use mrml_tls::{Certificate, ECDSA_SECP384R1_SHA384, verify_server_chain_at};
use std::ops::Range;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const ACTIVATION: &str = "/etc/mrml/certd/p384/activation.bin";
const CHAIN: &str = "/etc/mrml/certd/p384/chain.pem";
const ROOT: &str = "/etc/mrml/certd/p384/root.pem";
const PROVIDER_SOCKET: &str = "/run/mrml/certd-p384/provider.sock";
const PROVIDER_CAPABILITY: &str = "/run/secrets/certd-p384-provider.cap";
const ACTIVATION_HEADER_BYTES: usize = 224;
const MAX_SERVER_NAME_BYTES: usize = 253;
const MAX_PEM_BYTES: usize = 16 * 1024;

struct Activation<'a> {
    name: &'a str,
    route: TlsSigningRoute,
    key_generation: u64,
    policy_generation: u64,
    provider: CertdPeerIdentity,
    request_ids: Range<u64>,
    leaf_digest: [u8; 32],
    chain_digest: [u8; 32],
    root_digest: [u8; 32],
}

impl<'a> Activation<'a> {
    fn decode(record: &'a [u8]) -> Result<Self, &'static str> {
        let (header, name) = record
            .split_at_checked(ACTIVATION_HEADER_BYTES)
            .ok_or("truncated P-384 activation")?;
        if header[..8] != *b"MRMLPA01" || name.len() > MAX_SERVER_NAME_BYTES {
            return Err("invalid P-384 activation");
        }
        let name = std::str::from_utf8(name).map_err(|_| "invalid P-384 server name")?;
        let dns = DnsIdentifier::parse(name, false).map_err(|_| "invalid P-384 server name")?;
        if dns.as_str() != name {
            return Err("P-384 server name must be canonical");
        }
        let u64_at = |offset| {
            u64::from_be_bytes(
                header[offset..offset + 8]
                    .try_into()
                    .expect("fixed activation field"),
            )
        };
        let activation = Self {
            name,
            route: TlsSigningRoute {
                identity: TlsIdentityId(header[8..24].try_into().expect("fixed identity")),
                identity_generation: u64_at(24),
                route_generation: u64_at(40),
                capability_id: header[56..72].try_into().expect("fixed capability ID"),
                key_identity: TlsKeyIdentity(
                    header[128..160].try_into().expect("fixed SPKI digest"),
                ),
            },
            key_generation: u64_at(32),
            policy_generation: u64_at(48),
            provider: CertdPeerIdentity {
                uid: u32::from_be_bytes(header[72..76].try_into().expect("fixed UID")),
                gid: u32::from_be_bytes(header[76..80].try_into().expect("fixed GID")),
            },
            request_ids: u64_at(80)..u64_at(88),
            leaf_digest: header[96..128].try_into().expect("fixed leaf digest"),
            chain_digest: header[160..192].try_into().expect("fixed chain digest"),
            root_digest: header[192..224].try_into().expect("fixed root digest"),
        };
        if activation.request_ids.start == 0
            || activation
                .request_ids
                .end
                .saturating_sub(activation.request_ids.start)
                < 2
        {
            return Err("invalid P-384 request ID lease");
        }
        Ok(activation)
    }
}

pub(super) fn serve() -> Result<(), &'static str> {
    let record = open_owner_file(ACTIVATION, ACTIVATION_HEADER_BYTES + MAX_SERVER_NAME_BYTES)?;
    let activation = Activation::decode(record.expose())?;
    let chain_pem = open_owner_file(CHAIN, MAX_PEM_BYTES)?;
    let root_pem = open_owner_file(ROOT, MAX_PEM_BYTES)?;
    if Sha256::digest(chain_pem.expose()) != activation.chain_digest
        || Sha256::digest(root_pem.expose()) != activation.root_digest
    {
        return Err("P-384 activation chain or root substitution");
    }
    let chain =
        PemCertificateChain::parse(chain_pem.expose()).map_err(|_| "invalid P-384 chain")?;
    let roots = PemCertificateChain::parse(root_pem.expose()).map_err(|_| "invalid P-384 root")?;
    if roots.count() != 1 {
        return Err("P-384 activation requires one explicit root");
    }
    let leaf_der = chain.certificate(0).ok_or("P-384 leaf is absent")?;
    if Sha256::digest(leaf_der) != activation.leaf_digest {
        return Err("P-384 activation leaf substitution");
    }
    let leaf = Certificate::parse(leaf_der).map_err(|_| "invalid P-384 leaf")?;
    leaf.verify_hostname(activation.name)
        .map_err(|_| "P-384 leaf hostname mismatch")?;
    let binding = P384ProviderBinding::new(
        leaf_der,
        activation.route,
        activation.key_generation,
        activation.policy_generation,
    )
    .map_err(|_| "invalid P-384 provider leaf binding")?;
    let root_der = roots.certificate(0).ok_or("P-384 root is absent")?;
    let chain_refs: Vec<&[u8]> = (0..chain.count())
        .map(|index| {
            chain
                .certificate(index)
                .ok_or("P-384 chain entry is absent")
        })
        .collect::<Result<_, _>>()?;
    let now = unix_time().ok_or("P-384 activation has no valid clock")?;
    verify_server_chain_at(&chain_refs, &[root_der], now, chain.count())
        .map_err(|_| "P-384 activation chain is not authorized by the configured root")?;
    let mut validity = (0, u64::MAX);
    for certificate in chain_refs.into_iter().chain([root_der]) {
        let certificate =
            Certificate::parse(certificate).map_err(|_| "invalid P-384 chain entry")?;
        certificate
            .require_no_tls_features()
            .map_err(|_| "unsupported P-384 TLS features")?;
        validity.0 = validity.0.max(certificate.not_before());
        validity.1 = validity.1.min(certificate.not_after());
    }
    // verify_server_chain_at checks issuer times. The binding checked leaf
    // time. Retain the intersection, including the selected trust anchor.
    if now < validity.0 || now >= validity.1 {
        return Err("P-384 activation is outside its validity interval");
    }

    let peers = P384ProviderPeers::new(CERTD_PEER, activation.provider)
        .map_err(|_| "invalid P-384 provider identity")?;
    let client = HostedP384ProviderClient::new(
        leaf_der,
        binding,
        Path::new(PROVIDER_SOCKET),
        peers,
        load_channel_capability(PROVIDER_CAPABILITY)?,
        activation.request_ids,
    )
    .map_err(|_| "cannot initialize P-384 provider route")?;
    let publication = GitdIdentityPublication {
        chain: &chain,
        generation: activation.route.identity_generation,
        leaf_spki_digest: leaf.spki_sha256(),
        leaf_validity: (leaf.not_before(), leaf.not_after()),
        scheme: ECDSA_SECP384R1_SHA384,
    };

    certd_hosted_lifecycle::install_termination_handlers()?;
    let capability = load_channel_capability(GITD_CAPABILITY)?;
    let listener = UnixCertdListener::bind(
        Path::new(GITD_SOCKET),
        0o660,
        CertdChannelPolicy {
            role: CertdChannelRole::Gitd,
            peer: GITD_PEER,
        },
    )
    .map_err(|_| "cannot bind P-384 Gitd channel")?;
    // Hold the exclusive socket directory lease before using a provisioned
    // activation and prove the bound route before publishing readiness.
    let mut challenge = [0; 32];
    mrml_runtime::fill_random(&mut challenge).map_err(|_| "cannot challenge P-384 provider")?;
    let mut hash = Sha256::new();
    hash.update(b"MRML Certd hosted P384 activation proof v1\0");
    hash.update(&Sha256::digest(record.expose()));
    hash.update(&challenge);
    let mut signature = [0; MAX_P384_CERTIFICATE_VERIFY_SIGNATURE_BYTES];
    client
        .sign_certificate_verify(&hash.finalize(), &mut signature)
        .map_err(|_| "P-384 provider activation proof failed")?;

    serve_channel(
        listener,
        capability,
        CertdChannelRole::Gitd,
        GITD_PEER,
        |op, payload, output| {
            let now = unix_time().ok_or(())?;
            if now < validity.0 || now >= validity.1 {
                return Err(());
            }
            match op {
                CertdChannelOperation::Health if payload.is_empty() && output.len() >= 5 => {
                    output[..5].copy_from_slice(b"ready");
                    Ok(5)
                }
                CertdChannelOperation::GetIdentitySnapshot => {
                    let name = parse_identity_name(payload)?;
                    if name != activation.name {
                        return Err(());
                    }
                    publication.write(name, output)
                }
                CertdChannelOperation::SignTls13CertificateVerify => {
                    let request = GitdCertificateVerifyRequest::parse(payload)?;
                    if request.generation != publication.generation
                        || request.scheme != publication.scheme
                    {
                        return Err(());
                    }
                    let mut signature = [0; MAX_P384_CERTIFICATE_VERIFY_SIGNATURE_BYTES];
                    let length = client
                        .sign_certificate_verify(&request.transcript, &mut signature)
                        .map_err(|_| ())?;
                    request.write_response(&signature[..length], output)
                }
                CertdChannelOperation::WaitForIdentityGeneration => write_generation_status(
                    parse_generation_wait_request(payload)?,
                    publication.generation,
                    output,
                ),
                _ => Err(()),
            }
        },
    )
}

fn open_owner_file(path: &str, maximum: usize) -> Result<HostedSecret, &'static str> {
    HostedSecret::open(Path::new(path), 0, 0o444, maximum)
        .map_err(|_| "cannot open owner-provisioned P-384 activation input")
}

fn unix_time() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}
