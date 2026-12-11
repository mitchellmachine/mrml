# Local ACME PKIX fixture provenance

These public certificates were issued by a disposable OpenSSL test CA on
2026-12-06. The leaf and root use RSA-3072 and SHA-256 with RSA PKCS#1 v1.5.
The leaf has serial D5 and the sole SAN `git.example`, with a critical
non-CA basic constraint, critical digital signature key usage, and TLS
server-auth EKU. The root has subject `MRML-RSA-Local-Test-CA`, a critical
CA/path-length constraint, and critical certificate-signing/CRL-signing usage.

The repository retains the public certificates only. OpenSSL supplies
independent fixture evidence.
