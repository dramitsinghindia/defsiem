# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [6.1.0] - 2026-12-24

### Added
- `setup_opensearch.sh --role status`: read-only health, CCR and ISM probe (exit 2 when degraded).
- `setup_opensearch.sh --role dr-promote --confirm`: guarded, documented DR failover.
- Real artifact signing (`rpmsign`, detached GPG for DEBs, Authenticode via `osslsigncode`),
  `SHA256SUMS` (+`.asc`), and SLSA v1 provenance with resolved upstream commits.
- EL10 agent build (`BUILD_AGENT_EL10` was previously ignored).
- Kustomize bases for `dc`, `dr`, `defsiem` and a production sizing overlay.
- Hermetic test suite (`tests/run_tests.sh`) and architecture-conformance checks (`tests/test_manifests.py`).
- CI: shellcheck, yamllint, actionlint-clean workflows, kubeconform, gitleaks, Trivy IaC, all with SHA-pinned actions.
- Release workflow: build matrix, SBOM/scan, signing, kind/Podman E2E, GitHub Release publication.
- Governance: SECURITY.md, CONTRIBUTING.md, CODEOWNERS, NOTICE, issue/PR templates, Dependabot, Makefile, pre-commit.
- Docs: architecture and operations runbook (failover, failback, certificate rotation, tuning).

### Changed
- `defsiem_build.sh`: runs from its own directory, validates `--target`, adds `--help`/`--version`,
  holds a `flock` run lock, and gates every phase by target (`sbom`, `sign` are now real targets).
- Build images are fully qualified (`docker.io/...`). Syft/Grype pinned instead of `:latest`, and Grype
  JSON reports are kept in `output/sbom/`.
- Configuration drift detection uses SHA-256.
- `--dashboards-url` is optional for `--role dc`, so a promoted DR can be reconfigured as primary.

### Fixed
- Every build aborted unless `DEFSIEM_WIN_CERT_PASS` was set, even unsigned builds.
- Failure telemetry was never sent (`log_error` exited before `emit_telemetry`). The ERR trap also
  passed only the first word of the failed command.
- `SRC_COMMIT`/`PKG_COMMIT` were unset on resumed runs.
- DEB packages were written to `output/debs/agents/<os>` instead of `output/debs/<os>`.
- `defsiem_build.sh` was committed without the executable bit.

## [6.0.0] - 2026-12-24

### Added
- Geo-distributed HA E2E on kind/Podman: DC and DR 3-node OpenSearch, CCR over mTLS, ISM
  hot (180d) → warm → cold, Dashboards auto-provisioning, Fluent Bit sidecar, Manager and Agent.
