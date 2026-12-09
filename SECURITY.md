# Security Policy

OID4Pay is agentic-payment infrastructure. We take security reports seriously
and value responsible disclosure.

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability.

Report it privately through GitHub private vulnerability reporting: open the
repository's Security tab and choose "Report a vulnerability", or go straight to
https://github.com/oid4pay/oid4ac-go/security/advisories/new. Include:

- a description of the issue and its impact,
- steps to reproduce or a proof of concept,
- the affected version or versions.

You will receive an acknowledgement within three business days. We aim to share
a remediation timeline within ten business days and will keep you informed
through to disclosure. We are happy to credit reporters who wish to be named.

## Scope

This repository contains the OID4Pay Go merchant SDK
(`github.com/oid4pay/oid4ac-go`). Reports against it are in scope. Vulnerabilities
in the operated OID4Pay services may be reported the same way.

## Supported versions

The module is at 0.x. Security fixes land on the latest tagged minor release.
While the library stabilises, pin to a version range you can update
promptly.

## Cryptographic surface

This library verifies signed payment mandates and HTTP message signatures.
It enforces an algorithm allowlist and rejects unsigned (`alg=none`) tokens. A
bypass of signature verification, of the algorithm allowlist, or of the replay
protections is high severity. Please report it as described above.
