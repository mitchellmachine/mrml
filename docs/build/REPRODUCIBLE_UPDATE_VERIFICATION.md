# Reproducible builds and local update verification

**Status: required design, not yet implemented end to end.** Existing fixture and build results do not establish that every MRML artifact is reproducible.

## Build contract

Every MRML build must produce byte-identical declared artifacts when independent builders use the same authenticated source, build recipe, target, profile, and pinned inputs. Record immutable identities and digests for the full dependency closure, including the compiler, linker, tools, generated inputs, and toolchain bootstrap. Control timestamps, paths, file order, locale, and other output-relevant inputs. Do not rely on live network access, an ambient cache, machine identifiers, or undeclared host state. Logs and other diagnostics are not build artifacts.

Require clean independent builds to match for the same target and profile. Different targets and profiles are separate build identities. An externally supplied binary with a pinned digest is not a reproducible build. If a changed component cannot be rebuilt and compared, the normal update gate does not pass.

## Local verification before activation

1. Authenticate the release metadata and manifest of sources and build inputs under owner-selected policy. Check freshness, rollback state, and independent release evidence. Verify both signed artifact hashes, **SHA-512 and SHA3-512**, over the original distributed bytes, including embedded signing material.
2. Identify changes by comparing authenticated manifests locally. Rebuild every changed component and any dependent artifact that changes because of it. Fetch only public, pinned build inputs through the update privacy policy; do not send installed inventory, local build results, or identifiers. Use an isolated, resource-bounded builder with no network, secrets, signing keys, or install authority during execution. Start from previously trusted build tools: a new toolchain cannot establish its own trust.
3. Compare the complete deterministic output with the exact staged artifact. Prefer detached signing so the entire artifact can match. Where signing must be embedded, exclude only the format-defined certificate and associated signing-envelope bytes and fields whose only purpose is describing that envelope. Parse the format with strict bounds, and reject unknown layouts, overlaps, or executable content in the excluded region. All other bytes must match. Verify the original certificate, signature, and owner authorization separately. Never ignore unrelated timestamps, executable headers, package metadata, or padding to make a mismatch pass.
4. If any rebuild or comparison fails or cannot be performed, do not activate the candidate. Keep the current verified generation and provide a local, accessible explanation. A match does not grant install authority; normal staging, health, and rollback rules still apply. Independently authorized owner-controlled offline recovery remains available.

A matching rebuild shows the staged bytes agree with the pinned inputs. It does not prove that the source, compiler, or dependencies are safe.

See [Build system](BUILD_SYSTEM.md#reproducibility-and-supply-chain), [Deployment](../DEPLOYMENT.md#activation-recovery-and-rollback), and [Update privacy](../network/UPDATE_METADATA_PRIVACY.md). For the general definition, see [Reproducible Builds](https://reproducible-builds.org/docs/definition/).
