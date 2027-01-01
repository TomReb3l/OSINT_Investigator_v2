# Security

## Local installation

OSINT Investigator stores investigation data, uploads and evidence on the local filesystem. The SQLite database is not encrypted in its entirety. Use operating-system disk encryption, restrictive filesystem permissions, a dedicated account and protected backups. Do not expose a local installation to an untrusted network without authentication and appropriate transport security.

Stored API keys and TOTP secrets use application-level encryption; this does not protect all investigation content or a compromised running host. Protect the local settings secret and keep it separate from unprotected backup copies. Use encrypted backups for sensitive data.

## Distribution

Verify release archives against SHA256SUMS before use. Checksums detect corruption but do not independently authenticate the publisher. Current binaries are unsigned. Obtain them through a trusted distribution channel.

## Vulnerability reporting

Use the repository's private vulnerability reporting feature if available, or contact the maintainer privately. Do not publish credentials, investigation records or exploit details in public issues.

## Known dependency advisories

- **Pillow, CVE-2026-137940 (GHSA-rr9w-vmjp-9cg9):** a crash in the `ImageMath` divide and modulo operators, affecting releases up to 13.0.0. OSINT Investigator does not use `ImageMath`, so the affected code is not reachable through the application. Pillow will be upgraded once a fixed release is published (checked 2027-01-01: none yet).

## Assurance scope

Passing automated tests does not establish absence of vulnerabilities or compliance with any external certification or acceptance process.
