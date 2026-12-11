use super::{CERTD_PEER, CERTD_UID, directory_binding, load_channel_capability, route_capability};
use mrml_acme::DnsIdentifier;
use mrml_certificate::{
    AccountRsaSigningKey, ApprovedTls13CertificateVerify, CertdConfig, CertdPublicKey,
    CertificateRsaSigningKey, HostedRsaProvider, HostedRsaProviderChannel, HostedSecret,
    RSA_PROVIDER_BINDING_BYTES, RSA3072_SIGNATURE_BYTES, RsaProviderBinding, RsaProviderKeyRole,
    TlsIdentityId, TlsKeyIdentity, TlsSigningRoute,
};
use mrml_tls::{Certificate, RSA_PSS_RSAE_SHA256};
use std::path::Path;

const PROVIDER_SOCKET: &str = "/run/mrml/certd-rsa/provider.sock";
const PROVIDER_CAPABILITY: &str = "/run/secrets/certd-rsa-provider.cap";
const BINDING_ROOT: &str = "/etc/mrml/certd/rsa-bindings";

pub(super) type HostedAccountKey = AccountRsaSigningKey<HostedRsaProvider>;

pub(super) struct HostedCertificateKey(CertificateRsaSigningKey<HostedRsaProvider>);

impl HostedCertificateKey {
    pub fn key_generation(&self) -> u64 {
        self.0.key_generation()
    }

    pub fn route(&self) -> TlsSigningRoute {
        self.0.route()
    }

    pub fn public(&self) -> CertdPublicKey {
        CertdPublicKey::Rsa3072(*self.0.public_jwk())
    }

    pub fn write_csr<'a>(
        &mut self,
        identifiers: &[DnsIdentifier],
        wildcard_enabled: bool,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], ()> {
        self.0
            .write_configured_dns_csr(identifiers, wildcard_enabled, output)
            .map_err(|_| ())
    }

    pub fn require_leaf(&self, leaf: &Certificate<'_>) -> Result<(), ()> {
        leaf.require_exact_rsa3072_public_key(self.0.public_jwk().modulus())
            .map_err(|_| ())
    }

    pub fn sign_for_leaf<'a>(
        &mut self,
        leaf: &Certificate<'_>,
        transcript: [u8; 32],
        output: &'a mut [u8; RSA3072_SIGNATURE_BYTES],
    ) -> Result<&'a [u8], ()> {
        self.require_leaf(leaf)?;
        let approved = ApprovedTls13CertificateVerify::new(transcript, self.route());
        self.0
            .sign_tls13_certificate_verify(&approved, output)
            .map_err(|_| ())?;
        leaf.verify_tls13_server_certificate_verify(&transcript, RSA_PSS_RSAE_SHA256, output)
            .map_err(|_| ())?;
        Ok(&output[..])
    }
}

pub(super) struct HostedSigningKeys {
    pub account: HostedAccountKey,
    pub certificates: Vec<HostedCertificateKey>,
}

impl HostedSigningKeys {
    pub fn load(config: CertdConfig) -> Result<Self, &'static str> {
        let peer = config.rsa_signing_provider();
        if peer.uid == CERTD_UID {
            return Err("RSA signing provider must have a separate UID");
        }
        let provider = HostedRsaProviderChannel::new(
            Path::new(PROVIDER_SOCKET),
            CERTD_PEER,
            peer,
            load_channel_capability(PROVIDER_CAPABILITY)?,
        )
        .map_err(|_| "invalid RSA signing provider channel")?;
        Self::load_from(config, Path::new(BINDING_ROOT), 0, Some(&provider))
    }

    pub(super) fn load_from(
        config: CertdConfig,
        binding_root: &Path,
        binding_owner: u32,
        provider: Option<&HostedRsaProviderChannel>,
    ) -> Result<Self, &'static str> {
        let provider = provider.ok_or("configured RSA-3072 signing provider unavailable")?;
        let binding = load_binding(
            binding_root,
            binding_owner,
            config,
            config.account_generation,
            RsaProviderKeyRole::Account,
        )?
        .ok_or("persisted RSA account key identity is absent")?;
        let mut rsa_key_ids = Vec::new();
        // Check recent account identities for reuse without binding their signers.
        for generation in
            config.account_generation.saturating_sub(63).max(1)..config.account_generation
        {
            if let Some(previous) = load_binding(
                binding_root,
                binding_owner,
                config,
                generation,
                RsaProviderKeyRole::Account,
            )? {
                bind_unique_key(&mut rsa_key_ids, &previous)?;
            }
        }
        bind_unique_key(&mut rsa_key_ids, &binding)?;
        let bound = provider
            .bind(binding)
            .map_err(|_| "RSA account key proof failed")?;
        let account = HostedAccountKey::new(
            binding.public_key,
            bound,
            config.directory_generation,
            config.account_generation,
        )
        .map_err(|_| "invalid RSA account key policy")?;

        // Retain recent RSA certificate bindings for the still-active publication
        // if renewal has prepared a newer key.
        let mut certificates = Vec::new();
        for generation in config.key_generation.saturating_sub(63).max(1)..=config.key_generation {
            let Some(binding) = load_binding(
                binding_root,
                binding_owner,
                config,
                generation,
                RsaProviderKeyRole::Certificate,
            )?
            else {
                if generation == config.key_generation {
                    return Err("persisted RSA certificate key identity is absent");
                }
                continue;
            };
            bind_unique_key(&mut rsa_key_ids, &binding)?;
            let bound = provider
                .bind(binding)
                .map_err(|_| "RSA certificate key proof failed")?;
            let route = TlsSigningRoute {
                identity: TlsIdentityId(config.identity),
                identity_generation: generation,
                key_identity: TlsKeyIdentity([0; 32]),
                route_generation: config.policy_generation,
                capability_id: route_capability(config, generation),
            };
            let certificate = CertificateRsaSigningKey::new(
                binding.public_key,
                bound,
                route,
                generation,
                config.policy_generation,
                config.identifier_set_digest,
            )
            .map_err(|_| "invalid RSA certificate key policy")?;
            certificates.push(HostedCertificateKey(certificate));
        }
        Ok(Self {
            account,
            certificates,
        })
    }
}

fn bind_unique_key(
    ids: &mut Vec<[u8; 32]>,
    binding: &RsaProviderBinding,
) -> Result<(), &'static str> {
    let id = binding
        .key_identity()
        .map_err(|_| "invalid RSA key identity")?
        .0;
    if ids.contains(&id) {
        return Err("RSA key reused across roles or generations");
    }
    ids.push(id);
    Ok(())
}

fn load_binding(
    root: &Path,
    owner_uid: u32,
    config: CertdConfig,
    generation: u64,
    role: RsaProviderKeyRole,
) -> Result<Option<RsaProviderBinding>, &'static str> {
    let (object, policy_generation, scope_digest) = match role {
        RsaProviderKeyRole::Account => (
            config.account_identity,
            config.directory_generation,
            directory_binding(config),
        ),
        RsaProviderKeyRole::Certificate => (
            config.identity,
            config.policy_generation,
            config.identifier_set_digest,
        ),
    };
    let path = root.join(format!(
        "rsa-{}-{}-{generation:016x}.ref",
        role as u8,
        super::hex(&object)
    ));
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("cannot inspect persisted RSA key identity"),
        Ok(_) => {}
    }
    let encoded = HostedSecret::open(&path, owner_uid, 0o444, RSA_PROVIDER_BINDING_BYTES)
        .map_err(|_| "unsafe persisted RSA key identity")?;
    let binding = RsaProviderBinding::decode(encoded.expose())
        .map_err(|_| "invalid persisted RSA key identity")?;
    if binding.role != role
        || binding.object != object
        || binding.key_generation != generation
        || binding.policy_generation != policy_generation
        || binding.scope_digest != scope_digest
    {
        return Err("persisted RSA key identity disagrees with signing policy");
    }
    Ok(Some(binding))
}
