# Contributing to DefSIEM

## Workflow

1. Branch from `main` (`feature/<topic>` or `fix/<topic>`).
2. Make the change and keep every script `set -euo pipefail` clean.
3. Run the local gates (hooks: `pre-commit install`):

   ```bash
   make check        # shellcheck, yamllint, pyflakes, kubeconform, pytest, conformance tests
   ```

4. Open a pull request. CI must be green and a code owner must approve.
5. Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `ci:` …)
   and add a line under `## [Unreleased]` in `CHANGELOG.md`.

## Engineering rules

* **No secrets on argv or in git.** Read them from the environment, and pass them to tools via 0600
  files or stdin.
* **Pin everything.** Container images use explicit tags (digests for regulated releases). GitHub
  Actions use commit SHAs.
* **Idempotency.** Every phase and every OpenSearch call must converge when re-run.
* **Architecture invariants** are encoded in `tests/test_manifests.py`. If you intentionally change one
  (e.g. node count), update the test in the same PR and explain why.
* New `lib/*.sh` modules are sourced by the orchestrator. They must define functions only, with no
  side effects at source time.
* **Detection content:** every new rule needs a MITRE ATT&CK mapping and a test in
  `tests/unit/test_engine.py` (or a replay sample) proving it fires and does not fire.
* **Python:** support Python 3.9+ (RHEL 8/9 and Ubuntu LTS); no network access at runtime; no new
  dependency without a reason - every dependency must ship in the offline wheelhouse.

## Releasing

1. Move the `Unreleased` CHANGELOG entries under a new version heading.
2. Bump the version in `pyproject.toml`, `src/defsiem/__init__.py` and `build_settings.conf`
   (the build refuses to run if they disagree).
3. Tag and push: `git tag -s vX.Y.Z -m "DefSIEM vX.Y.Z" && git push origin vX.Y.Z`.

   The Release workflow builds, scans, signs, runs the E2E, and publishes the GitHub Release.

Required repository secrets for signed releases: `DEFSIEM_GPG_PRIVATE_KEY` (armored),
and `DEFSIEM_GPG_KEY_ID`.
