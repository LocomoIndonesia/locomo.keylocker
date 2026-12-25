# Security Policy — `locomo.keylocker`

## Security Boundary & Guarantees

`locomo.keylocker` is designed as a **local-first, localhost-bound Dedicated Security Plane** (`127.0.0.1:8250`) protecting credentials and sensitive files during AI coding agent workflows:

- **Zero-Knowledge at Rest:** All secret payloads and uploaded files are encrypted with `AES-256-GCM` + `AAD` under a 3-tier key hierarchy rooted in an Argon2id-derived Master Key that exists **only in RAM** while unlocked.
- **Zero-Exposure to LLMs:** Machine APIs (`/v1/*`) and MCP tools never return raw plaintext secrets into agent responses; secrets are injected inside KeyLocker or RAM-only `tmpfs` and scrubbed (`plaintext`, Base64, URL-encoded, Hex, reversed) before returning outputs.
- **Zero Host Project Mounts:** Container runs non-root (`uid=10001`), `cap_drop: ALL`, `no-new-privileges`, with zero bind-mounts to host source code directories.
- **Strict Localhost Isolation:** Rejects invalid `Host` headers (anti-DNS-rebinding), enforces strict Zero-CDN CSP, `HttpOnly; SameSite=Strict` session cookies, synchronizer/double-submit CSRF tokens, and rate limiting.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.
Report vulnerabilities responsibly to the maintainers of **LocomoIndonesia** with:
1. Component/endpoint affected and threat scenario.
2. Minimal reproduction steps or red-team test case.
3. Suggested mitigation (if available).

All verified security issues receive a regression test inside `backend/app/tests/`.
