# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities, exposed credentials, recovery phrases, or private keys in public GitHub issues.

Report vulnerabilities privately using [GitHub Private Vulnerability Reporting](https://github.com/rmb707/kachd/security/advisories/new) or by emailing `security@norfbay.com`.

## Security & Encryption Boundaries

Kachd maintains explicit, verifiable security boundaries across every client:

- **Private Direct & Group DMs (`openmls-v1`):** End-to-end encrypted using the shared Rust OpenMLS engine (`packages/secure-core/native`) with keys sealed in the platform Keychain/Keystore and per-origin isolated encrypted SQLite storage.
- **Community Channels:** Server-hosted and moderated so permissions, search, pins, polls, AutoMod, and audit logs work cleanly. Community channels are never labeled end-to-end encrypted.
- **Voice & Video:** Delivered via LiveKit with short-lived server-minted room tokens. Self-hosters operate their own LiveKit/TURN server or leave voice disabled cleanly.
- **Multi-Server Isolation:** Every server origin gets an isolated session store, database, and MLS key namespace.

See [docs/ENCRYPTION.md](docs/ENCRYPTION.md) for the complete cryptographic model and current audit status.
