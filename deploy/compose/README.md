# MRML hosted Linux Compose profiles

Use the profile that matches the deployment being reviewed:

| Profile | Starting points |
| --- | --- |
| Gitd and protected Git authority | [Git Compose file](compose.git.yaml), [Linux deployment](../../docs/gitd/edge/LINUX_DEPLOYMENT.md), and [current Git checkpoint](../../docs/gitd/operations/CURRENT_COMPLETION.md) |
| Certificate daemon and ACME worker | [ACME Compose file](compose.acme.yaml) and the certificate operator guide below |
| Isolated signer or credential agent | [Signer](compose.signer.yaml), [credential agent](compose.credential-agent.yaml), and [Git key providers](../../docs/gitd/client/KEY_PROVIDERS.md) |

The base Git deployment uses HTTP/2 over TCP. The recorded Docker acceptance
is bounded test evidence, not authorization to activate a public service.

## Certificate and ACME operator guide

Default hosted acmed and Certd images require the migrated RSA account,
active certificate, and owner-authorized provider described in the
[certificate operator handoff](../../docs/ACME_CUTOVER.md). The current
`certd.example.json` selects RSA-3072 and has placeholder provider IDs and
trust digest. The historical P-256 example and legacy enrollment steps apply
to the retained migration predecessor. Complete and verify migration before
using these images.

This directory defines the isolated Linux/amd64 certificate and ACME worker
images and the image-only Compose fragment. It does not redefine Gitd or the Git
authority. The certificate daemon has no network namespace; the ACME worker has
outbound connectivity but no published port. Neither service receives the
Docker socket or a repository mount.

The runtime base is the shell-free `distroless/cc-debian12` amd64 manifest
`sha256:777e96cf322c46bc32aca926c263624c4dc8d7cf37e2fa65ba2c7e697318ebbb`.
The throwaway binary-verification stage is Debian bookworm-slim amd64 manifest
`sha256:5ae3c39ebd15e229dcedd5cee596b2497182493d41ff162e824ba13fc1b2b867`.
Re-verify both digests against their authoritative registries before an
intentional base update.

On a trusted offline build workstation, first run the repository's complete
gates and build the two release binaries, then build the images from the
repository root:

```text
target/release/mrml build org.mrml.service.certificate --target linux --release
target/release/mrml build org.mrml.service.acme --target linux --release
docker buildx build --platform linux/amd64 --network=none --load \
  -f deploy/compose/Dockerfile.certd -t mrml/certd:VERSION .
docker buildx build --platform linux/amd64 --network=none --load \
  -f deploy/compose/Dockerfile.acmed -t mrml/acmed:VERSION .
```

Set `COSIGN_KEY` and `COSIGN_PUBLIC_KEY` to an offline signing keypair, then use
the bounded bundle builder (the output path must not already exist):

```text
COSIGN_KEY=/secure/cosign.key COSIGN_PUBLIC_KEY=/secure/cosign.pub \
  deploy/compose/build-offline-acme-bundle.sh VERSION /absolute/mrml-acme-VERSION.tar
```

The production VPS consumes that separately checksummed offline bundle containing
the two saved images, the Compose file, configuration, SBOMs, signatures, and
verification material. It must not receive the source tree, Rust toolchain,
Cargo cache, private keys, provider credential, account metadata, certificate
state, challenge state, or test-CA material.

Provision and verify host paths as root. `MRML_DEPLOY_ROOT` defaults to
`/mnt/mrml` and may only select another path below `/mnt`:

```text
sudo deploy/compose/provision-acme-host.sh
```

The script creates a fresh certd unlock key, acmed state-authentication key, and
paired channel capability files. It also creates a distinct backup-authentication
capability with equal, mode-`0400` copies owned by certd, acmed, and the one-shot
administration identity. The service copies are reserved for stopped-service
backup commands and are not mounted into either long-running container. It
deliberately does not invent the Cloudflare API token or
production policy files. Install `cloudflare-api-token` as `21004:21004` mode
`0400`; install `certd.json` and `acmed.json` as `0:0` mode `0444`; then rerun
the script. Docker Compose bind mounts do not encrypt secrets.

On the VPS, extract the bundle into a new empty directory, verify it before
loading either image, and inspect the recorded image identities:

```text
./verify-offline-acme-bundle.sh .
docker load -i images/certd.tar
docker load -i images/acmed.tar
cat images/certd.identity images/acmed.identity
```

After installing and rechecking configuration and secrets:

```text
install -m 0600 .env.production.example .env.production
# Edit .env.production and set the exact release version.
./validate-acme.sh
./start-acme.sh
./status-acme.sh
```

### Observe ordinary certificate renewal

Use [`validate-acme.sh`](validate-acme.sh) for the deployment files and resolved
Compose configuration. On the identified running deployment,
[`status-acme.sh`](status-acme.sh) lists the services and runs `mrml-acmed status`
in the worker. Record the observation time in UTC and compare reports from the
same deployment, account and TLS identity.

| Observation | Meaning |
| --- | --- |
| `account_phase=0` and `account_generation=0` | The worker found no local account record. |
| `identity_generation=0`, `renew_at_unix=0` and `health=unavailable` | The worker found no local renewal schedule. A command error instead means the observation failed. Keep the reported error, including any read, authentication or policy failure. |
| `account_phase=2` and a future `renew_at_unix` for the current generation | The local account record is active and the saved schedule is waiting. The deadline is in Unix seconds and can move after an ACME Renewal Information (ARI) refresh or retry backoff. |
| The clock reaches `renew_at_unix` | The schedule is time-eligible. The worker considers a new order in its completed-order branch and only while `renewal_failures` is below the configured `order_retry_limit`. |
| `event=renewal_failed` or `event=renewal_retry_limit` in the worker log | The first means the worker recorded an error while trying to create a replacement order. That error can occur before sending the request. The second means the retry limit blocked an attempt on that pass. |
| A newer `identity_generation` with the same `account_generation` | The worker recorded a schedule for a newer active generation. To record completed renewal, tie the expected completed replacement order to the same account and confirm the authenticated Certd active descriptor matches the expected TLS identity, generation and chain. Compare against the known predecessor. |

The worker's `configured_account_identity` is the public local account object
identifier. `configured_certificate_profile` comes from policy configuration.
`durable_account_identity` identifies the authenticated local record, or is
`none` when the record is absent. `durable_account_binding` distinguishes
`absent`, `pending`, `policy-mismatch` and `active`. An active binding means
the stored active record matches the configured account and generations.
`certificate_profile_evidence=configuration-only` describes the worker's view.
Use the active descriptor in
[`mrml cert status`](../../docs/ACME.md#rsa-only-https-cutover) to inspect the
published certificate profile. Confirm issuer state through separately approved
evidence.

The worker status field `health` is the stored expiry assessment and can lag
the current time. The Compose worker health check covers the local process,
account, schedule and Certd peer. Certd's `lifecycle-health` can pass before a
certificate is active. Issuer completion requires evidence from the deployed
issuer and active certificate. Account rollover additionally requires the owner
approval and exact same-account readback in the
[certificate migration handoff](../../docs/ACME_CUTOVER.md).

For an image-only upgrade or rollback, preload both images for the exact
version, then run the corresponding command as root. Both services must become
healthy before the new immutable version receipt is committed. Rollback changes
only the container images; authenticated certificate and ACME lifecycle state
is never rolled backward:

```text
sudo ./upgrade-acme.sh NEW_VERSION
sudo ./rollback-acme.sh PREVIOUS_VERSION
```

To force an authenticated renewal without editing durable state by hand, first
obtain a preview. The commit form stops the long-running worker, revalidates the
preview against the current authenticated schedule in a one-shot container,
commits the immediate schedule, and restarts the worker:

```text
./renew-acme.sh preview
./renew-acme.sh commit APPROVAL_SHA256_FROM_PREVIEW
```

A stale preview is rejected. This command does not bypass candidate validation
or activation policy; it only advances the next renewal attempt to the current
time.

After an interrupted order, exact DNS-01 values recorded in authenticated
challenge receipts can be cleaned with the worker stopped. The provider removes
only the matching value and preserves unrelated TXT values:

```text
./cleanup-acme-dns.sh confirm-exact-records
```

Certificate revocation uses an active-generation preview and an exact approval
digest. The commit form stops acmed while the durable revocation transaction is
submitted and restarts it on both success and failure:

```text
./revoke-acme.sh preview key-compromise
./revoke-acme.sh commit key-compromise APPROVAL_SHA256_FROM_PREVIEW
```

Do not retire or destroy the corresponding key merely because revocation was
requested; first confirm the terminal revocation state with `status-acme.sh`.

Run account rotation in an owner-authorized maintenance window using the
verified migration predecessor. For RSA TLS key renewal, provision the next
provider binding under the owner policy and keep the currently active binding
available until the replacement certificate activates. Both root-owned
configuration files must agree on the exact next generation. These helper
commands assume the corresponding image and bindings have already been
prepared:

```text
./rotate-acme-key.sh account EXPECTED_NEXT_GENERATION
./rotate-acme-key.sh tls EXPECTED_NEXT_GENERATION
```

Stopped-service component backup is available as the first half of the
multi-principal backup flow. It creates distinct encrypted, authenticated certd
and acmed components at one exact generation and immediately verifies both:

```text
./backup-acme.sh NONZERO_BACKUP_GENERATION
```

The components contain each service's own state and recovery secrets but are
AES-GCM protected by the separately provisioned backup capability. A combined
HMAC-authenticated manifest binds both ciphertexts, plaintext digests, roles,
file counts, and the shared generation. Restore requires root and an existing,
empty, root-owned mode-0700 directory under `/mnt`. The helper authenticates
the combined manifest first, restores each component under its service UID,
reopens and hashes every file, compares the two certd-acmed capability copies,
and emits component restore receipts:

```text
sudo ./restore-acme.sh NONZERO_BACKUP_GENERATION /mnt/EMPTY_RESTORE_ROOT
```

The helper never starts services. Supply reviewed deployment configuration and
the matching Gitd-side peer capability through the combined system recovery
flow, then run the activation validation gate before selecting the new root.

Compose cannot enforce a destination-aware outbound firewall. Apply host or
upstream egress policy for the configured ACME and DNS-provider origins. The
networkless certd design ensures that compromise of acmed does not reveal an
exportable TLS or ACME account private key.
