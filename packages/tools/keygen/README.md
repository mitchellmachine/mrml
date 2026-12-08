# mrml-keygen

Experimental host CLI for MRML ML-DSA-87 encrypted signing-key envelopes.
Not OpenSSH-compatible. Do not enroll keys or use it for production signing
until the key-generation side-channel review is complete.

    mrml-keygen generate NEW_FILE
    mrml-keygen verify FILE
    mrml-keygen public FILE

Before generation, use a trusted password manager to create and retain an
independent uniformly random 256-bit recovery secret, encoded as 64 hex
characters. It is **not a user-chosen password**. Neither a recognizable
string nor a poorly generated 64-character value provides 256 bits of
entropy. Do not pass the secret in arguments, environment, scripts, a shell
history, or redirected input. The tool reads a native terminal without
echo and confirms the recovery secret before key generation. Keep that
secret in separate custody from the encrypted file; losing it prevents
recovery. Use an owner-controlled directory on a local filesystem. To
cancel hidden entry, press Ctrl+C. Never type a real secret during testing.

Generation uses exclusive owner-only creation and won't replace an
existing file. On Linux, the process umask may make the file owner-read-only,
but it must leave owner read permission. Generation never widens the resulting
mode. A generated file is a binary MRML v1 envelope. No plaintext
signing seed is written to disk. Verification checks the authenticated
envelope and re-derives the public key from the seed. The public command
uses the same verification and emits only the public key in hexadecimal.
Generation and verification report the public key fingerprint. These are
not assertions about key ownership or trust. There is no CLI operation to
export the plaintext signing seed or to sign data.

## V1 binary envelope

The fixed 2,696-byte object uses these fields:

| Bytes | Field |
| --- | --- |
| 0..8 | ASCII MRMLKEY and one NUL |
| 8..10 | Big-endian version 1 |
| 10..12 | Big-endian algorithm-suite identifier 1 |
| 12..44 | 32 fresh OS-random salt bytes |
| 44..56 | 12 fresh OS-random nonce bytes |
| 56..2648 | FIPS 204 ML-DSA-87 public key, 2592 bytes |
| 2648..2680 | Ciphertext of the separately generated 32-byte FIPS 204 key-generation seed |
| 2680..2696 | RFC 8439 Poly1305 authentication tag |

The entire header (0..2648) is associated data. HKDF-SHA-256 uses the
salt and 256-bit recovery secret, with the exact ASCII info string
"MRML key envelope v1 | ML-DSA-87 seed | ChaCha20-Poly1305". Its 32-byte
output is the ChaCha20-Poly1305 key. Files of other sizes or versions are
rejected. No passwords, algorithm negotiation, or plaintext fallback
are supported. The 256-bit symmetric key size is distinct from the
128-bit authentication tag and does not make the enclosing host or
user-selected recovery material quantum-safe.

Erasures of owned seed and derived-key buffers are best effort and don't
cover compiler copies, hardware traces, system snapshots, terminal
infrastructure, or external backups. Exact TTY state is restored on
normal returns and interactive cancellation, not guaranteed after a
process is forcibly killed. No side-channel or hardware validation claim.
