# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.2.0] - 2026-12-26

### Added
- **Kavach EDR alerts raise DefSIEM alerts.** They were stored as plain text and never alerted. A decoder
  reads the forwarded JSON (host, user, process, hashes, addresses, ATT&CK technique) and three rules
  (`DS-EDR-9001` to `9003`) keep Kavach's own severity. See [docs/kavach.md](docs/kavach.md).
- **Syslog over TLS** (`listen.syslog_tls`, off by default), which is the only way Kavach forwards.
- Rule key `mitre_from_event`: the alert carries the technique the sending product reported.

### Security
- Login and agent-enrollment throttling is stored in SQLite, so lockouts survive restarts and are
  shared between processes; logins for unknown accounts do the same password-hashing work as real
  ones (no username enumeration by timing).
- Air-gap bundles: total-size, archive-size and manifest-size limits, strict manifest validation,
  Windows-unsafe file names rejected, and multi-section installs roll back as a unit on failure.
- Detection rules: nesting-depth limit and stricter validation of rule input.
- API: length limits on request fields; cases cannot reference non-existent alerts; alert search
  escapes SQL `LIKE` wildcards; Prometheus labels are escaped.

### Changed
- Air-gap bundles are reproducible: `SOURCE_DATE_EPOCH` sets the manifest timestamp, and gzip
  metadata is fixed.

### Fixed
- Malformed BSD syslog timestamps no longer drop the record; 29 February rolls back safely.
- Checking a user against an unknown role denied access instead of raising an error.

## [1.1.0] - 2026-12-24

### Added
- **Windows agent**: Windows Event Log collection (Security, System, PowerShell/Operational, Sysmon,
  Defender; configurable channels and event-ID filters) via wevtapi with per-channel `EventRecordID`
  bookmarks that advance only after events are spooled; automatic bookmark reset on recreated logs;
  missing/inaccessible channels disabled with a clear reason.
- **Native Windows service** (`defsiem agent service-run`, advapi32 via ctypes): SCM start/stop/shutdown,
  graceful stop reported to the server, rotating JSON log, one-time token consumed and deleted.
- **Windows decoder** (server-side): Security 4624/4625/4634/4647/4648/4672/4688/4697/4698/4719/4720-4726/
  4728/4732/4740/4756/4768/4769/4771/4776/1102, System 7045/104, Sysmon 1/3/11/22, PowerShell 4104,
  Defender 1116/1117/5001 -> ECS-style fields; DTD-free XML parsing.
- **23 Windows detection rules** (`DS-WIN-*`) incl. brute force, password spraying, Kerberoasting,
  privileged group changes, log clearing, suspicious services, PowerShell abuse, credential dumping,
  Office-spawned shells, LOLBins and shadow-copy deletion.
- **Windows package**: self-contained `defsiem-agent-<v>-windows-amd64.zip` (embedded CPython, binary
  wheels only) and `install.ps1` (integrity check, virtual service account in Event Log Readers,
  restrictive ProgramData ACL, restart-on-failure, uninstall/purge).
- `defsiem server alerts` CLI; Windows CI job running pytest with the real Event Log API, PSScriptAnalyzer
  and a service E2E with real 4625/7045 events; Windows package in the release pipeline.
- docs/windows.md (collection, rules, audit policy, install, operations).
- Service installs logged twice by Windows (System 7045 + Security 4697) raise a single alert.

### Fixed
- Admin CLI commands (`server agents`, `server token`, ...) reset the live server's agent connection
  state in the shared database; connection state is now owned by the running server only.
- Revocation performed out-of-band (CLI) is now enforced on a live agent session at its next batch.
- Artifact collection for signing aborted under `set -e` when an artifact directory was absent.
- Alert summaries render missing fields as `-` instead of `?`.
- Server and agent crashed in Kubernetes trying to `chmod` volume mount points they do not own.
- Secrets read from environment variables are whitespace-stripped (a trailing newline from a
  file-based Kubernetes Secret made the bootstrap enrollment token never match).
- `podman build` was passed an unsupported `--network bridge` flag (image build failed in release).
- Release pipeline: current Syft/Grype (the old pins could no longer fetch the vulnerability DB);
  the gate fails on fixable critical vulnerabilities and publishes the full reports; image picks up
  OS security updates.

- Offline-installer SBOMs listed no Python packages (Syft does not catalogue loose wheels), so the
  vulnerability gate never covered them; wheel metadata is now unpacked for scanning, an SBOM with
  fewer packages than shipped wheels fails the build, and Grype reports are published with releases.

### CI
- Container image build and the full kind/Podman geo-HA E2E (DC + DR OpenSearch, CCR, ISM,
  Dashboards, DefSIEM server + agent) now run on feature branches, each publishing a verification
  summary; release candidates (`vX.Y.Z-rc.N`) publish as GitHub pre-releases.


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
