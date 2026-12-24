# Security Policy

## Reporting a vulnerability

Please **do not open public issues for security problems.** Report them privately through
[GitHub Security Advisories](https://github.com/dramitsinghindia/defsiem/security/advisories/new).
Include affected versions, reproduction steps and impact. Expect an acknowledgement within 3 business
days and a remediation plan within 14 days for confirmed issues.

## Supported versions

| Version | Supported |
|---|---|
| latest `main` / latest release tag | ✅ |
| older tags | ❌ (rebuild from the latest tag) |

## Security controls

| Area | Control |
|---|---|
| Agent channel | Mutual TLS (TLS ≥ 1.2, ECDSA P-384); per-agent certificates issued from CSRs (keys never leave endpoints); identity taken from the certificate, never from agent-supplied data; revocation with immediate disconnect; superseded certificates rejected by fingerprint |
| Enrollment | One-time, expiring, SHA-256-hashed tokens; per-source failure rate limiting; every attempt audited |
| Console / API | scrypt password hashing with a complexity policy; short-lived HS256 JWTs; RBAC (viewer/analyst/admin) on every route; append-only audit log; CSP `default-src 'self'`, `X-Frame-Options: DENY`, no third-party assets; DOM built without `innerHTML` |
| Offline content | Ed25519-signed manifests, per-file SHA-256, unlisted/unsafe member rejection, monotonic sequence (anti-replay/rollback), rules compiled before install, atomic swap |
| Secrets | Read from environment or 0600 files only - never argv or config files; generated keys/secrets written 0600; gitleaks in CI |
| Runtime hardening | Containers: non-root UID 10001, read-only root FS, all capabilities dropped, seccomp RuntimeDefault, no service-account token. systemd: ProtectSystem=strict, NoNewPrivileges, minimal capabilities (agent: CAP_DAC_READ_SEARCH only) |
| Supply chain | Pinned images and SHA-pinned GitHub Actions (Dependabot), SPDX SBOMs, Grype critical-vulnerability gate, GPG detached signatures, SHA256SUMS, SLSA v1 provenance, reproducible archives |
| Data platform | OpenSearch TLS everywhere, CCR over mTLS with node-DN allowlist, least-privilege ingest role, NetworkPolicies |

## Known limitations and accepted risks

* The server keeps alert triage state in SQLite: run **one server per site** (`replicas: 1`, `Recreate`) on persistent storage. Alerts and events are durably replicated in OpenSearch DC/DR regardless.
* The bootstrap enrollment token from `DEFSIEM_ENROLLMENT_TOKEN` is multi-use and long-lived by design (fleet automation). Rotate it by changing the secret; prefer console-issued single-use tokens for manual enrollment.
* OpenSearch pods start as root solely to raise `RLIMIT_MEMLOCK` (`bootstrap.memory_lock=true`), then drop to UID 1000; the `vm.max_map_count` init container is privileged. Trivy reports these; they are reviewed, not suppressed.
* OpenSearch transport hostname verification is off because CCR sniff mode connects to pod IPs; peer identity is enforced by the shared CA plus the node-DN allowlist.
* The QA PKIs are generated per E2E run. Production should use an organisational CA (point `tls.*` at it).
