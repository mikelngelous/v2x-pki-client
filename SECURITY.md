# Security Policy

## Reporting a vulnerability

Please report security issues privately via [GitHub Security
Advisories](https://github.com/mikelngelous/v2x-pki-client/security/advisories/new).
Include:

- Affected version / commit
- Reproduction steps or a minimal test case
- Impact assessment (what an attacker could achieve)

Expect an initial response within 5 business days.

## Scope

This is a pre-1.0 reference and integration client, not a certified product.
Fixes are best-effort. There is no LTS policy.

`PlaintextFileKeyStore` stores private keys unencrypted on disk and is **DEV ONLY**.
A PKCS#11/HSM backend is planned.
