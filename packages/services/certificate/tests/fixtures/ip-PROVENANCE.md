# IP certificate fixture provenance

These public certificates were issued by a disposable OpenSSL test CA on
2026-12-06. The root and leaf use RSA-3072 and SHA-256 with RSA PKCS#1 v1.5.
The leaf has serial D4, a critical non-CA basic constraint, critical digital
signature key usage, TLS server-auth EKU, and the exact SAN set
`git.example`, `192.0.2.1`, and `2001:db8::1`. The repository retains the
public certificates only.
