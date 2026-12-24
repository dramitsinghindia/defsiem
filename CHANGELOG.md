# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-24

DefSIEM becomes an original, self-contained SIEM for closed and air-gapped networks. The previous
build suite, which packaged third-party upstream source, has been **removed entirely**.
Version numbering restarts at 1.0.0 for the product.

### Added
- **Agent** (`defsiem agent`): rotation- and truncation-aware file tailing, journald, file integrity
  monitoring, host inventory, lifecycle events; SQLite spool with at-least-once delivery; mTLS
  transport with acknowledged batches, back-pressure handling and instant reconnect.
- **Server** (`defsiem server`): mTLS agent channel (1514), token + CSR enrollment (1515), syslog
  UDP/TCP (RFC 3164/5424, octet counting), bounded pipeline, NDJSON and OpenSearch outputs,
  retention, Prometheus metrics.
- **Decoders**: sshd, PAM, sudo, su, account management, netfilter, web access logs, JSON,
  key=value appliances; ECS-style normalisation.
- **Detection engine**: YAML rule language (all/any/not, 14 operators incl. CIDR and IOC),
  threshold, distinct-count and sequence correlation, per-entity suppression, MITRE ATT&CK mapping.
- **34 built-in rules** across authentication, privilege, accounts, FIM, network, web, threat intel
  and platform self-protection.
- **Threat intelligence** store (IP/CIDR, domain, hash, URL) fed by bundles.
- **Analyst console** and **REST API** with RBAC, triage workflow, notes, cases, agents, rule
  tester, user administration, bundle import and audit log - fully offline (strict CSP).
- **Air-gap tooling**: Ed25519-signed content bundles with replay/rollback protection; offline
  installers for EL8/EL9/Ubuntu 22.04/24.04 with hardened systemd units; OCI image archive.
- CLI: `rules validate|test`, `decode`, `bundle keygen|create|verify`, `pki init`, server
  administration commands.
- Kubernetes: `defsiem-server` (+ Fluent Bit sidecar shipping alerts and events) and
  `defsiem-agent` workloads, NetworkPolicy, console NodePort; events indexed as `defsiem-events-*`
  with ISM and CCR alongside alerts.
- 47 pytest tests incl. real-TLS end-to-end (enrollment, detection, syslog, revocation, outage
  spooling); CI on Python 3.9/3.11/3.12.

### Changed
- `defsiem_build.sh` targets are now `test | wheel | offline | image | sbom | sign | smoke | all`.
- SBOM/signing operate on wheels, offline installers, OCI images and SBOMs.
- OpenSearch index template maps the DefSIEM alert schema; Dashboards gains a MITRE ATT&CK panel and
  an events index pattern; Fluent Bit no longer emits a duplicate `@timestamp`.
- The OpenAPI schema stays at `/api/openapi.json`; the CDN-dependent Swagger page is disabled.

### Removed
- Upstream clone, rebranding, RPM/DEB/MSI compilation modules and their configuration.

## [6.0.0] - [6.1.0] - 2026-12-24 (retired)

Releases of the earlier packaging build suite. Superseded by DefSIEM 1.0.0; see git history for details.
