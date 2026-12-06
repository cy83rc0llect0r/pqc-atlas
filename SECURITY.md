# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately**:

1. Use GitHub's private vulnerability reporting: **Security → Report a vulnerability** (or [open a security advisory](https://github.com/cy83rc0llect0r/PQS-Atlas/security/advisories/new)).
2. If private reporting is unavailable to you, contact the repository owner via the contact point listed in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Please do **not** open a public issue for a security vulnerability. Include what you found, how to reproduce it, and any affected versions or files. We will respond and keep you informed about the fix.

## Scope

In scope:

- The local hub application and its HTTP API surface (auth token handling, the vault, uploads/exports, CSP and host checks).
- The connectors (credential handling, request construction, secret scrubbing).
- The analysis pipeline and report/export generation (injection, secret leakage into outputs).

Out of scope:

- Vulnerabilities **in the systems you scan**. PQC Atlas is a read-only inventory tool: only assess targets you are authorised to test.
- Third-party services (CDN/cloud providers) and their APIs.
- Social engineering, physical attacks, and anything requiring access to a real user's data.

## Supported versions

The current `main` branch (version **1.0.x**). Security fixes are applied to `main`; no backports are maintained for older lines.

## The read-only security model (short version)

PQC Atlas never writes to your targets: active scans are TLS/SSH handshakes only, and every connector is GET-only over TLS. Credentials live in an encrypted local vault, are held in memory for a single call, and are scrubbed from error text and logs. The workspace database and reports contain your full cryptographic inventory — treat them as confidential and restrict access to them.