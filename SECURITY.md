# Security Policy

## Reporting a vulnerability

Please **do not open public issues for security problems.** Report them privately through
[GitHub Security Advisories](https://github.com/dramitsinghindia/defsiem/security/advisories/new).
Include affected versions, reproduction steps and impact. Expect an acknowledgement within 3 business
days and a remediation plan within 14 days for confirmed issues.

Vulnerabilities in upstream Wazuh code should also be reported to Wazuh
(<https://github.com/wazuh/wazuh/security>).

## Supported versions

| Version | Supported |
|---|---|
| latest `main` / latest release tag | ✅ |
| older tags | ❌ (rebuild from the latest tag) |

## Security controls in this repository

| Area | Control |
|---|---|
| Secrets | Passwords and keys come from the environment only. They are never on argv (curl config files, `--from-file` Secrets, `osslsigncode -readpass`). gitleaks runs in CI. |
| Supply chain | Pinned container images and SHA-pinned GitHub Actions (kept current by Dependabot), SPDX SBOMs, Grype critical-vulnerability gate, GPG/Authenticode signing, `SHA256SUMS`, SLSA v1 provenance |
| Transport | OpenSearch REST and transport TLS 1.2/1.3 only. CCR over mTLS with a shared private CA and a node-DN allowlist. Demo certificates disabled. |
| Least privilege | Fluent Bit writes as a dedicated index-only role, with a read-only root filesystem and all capabilities dropped except `DAC_READ_SEARCH`. NetworkPolicies restrict 9300 to OpenSearch peers. |
| Build isolation | Every compile runs in a throwaway Podman container. A `flock` run lock prevents concurrent state corruption. |

## Known, accepted risks (QA reference deployment)

* OpenSearch pods start as root solely to raise `RLIMIT_MEMLOCK` (required by
  `bootstrap.memory_lock=true`), then drop to UID 1000. The `vm.max_map_count` init container is
  privileged. Trivy reports these findings and they are reviewed, not suppressed.
* Transport hostname verification is off because CCR sniff mode connects to pod IPs. Peer identity is
  enforced by CA plus DN allowlist instead.
* The QA PKI is ephemeral and generated per run. Production must use an organisational CA (e.g.
  cert-manager with an issuer backed by your PKI or HSM).
