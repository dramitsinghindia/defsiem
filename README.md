# DefSIEM — Tier-0 Build Suite & Geo-Distributed HA Platform

[![CI](https://github.com/dramitsinghindia/defsiem/actions/workflows/ci.yml/badge.svg)](https://github.com/dramitsinghindia/defsiem/actions/workflows/ci.yml)
[![Release](https://github.com/dramitsinghindia/defsiem/actions/workflows/release.yml/badge.svg)](https://github.com/dramitsinghindia/defsiem/actions/workflows/release.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

DefSIEM is an enterprise distribution of the open-source [Wazuh](https://github.com/wazuh/wazuh) SIEM/XDR.
This repository is its **reproducible, supply-chain-hardened build suite** and its **reference
deployment**: a geo-distributed, highly available OpenSearch backend (DC + DR) on Kubernetes.

| Capability | What you get |
|---|---|
| **Packaging** | Manager RPM (EL8), Agent RPMs (EL8/9/10), Agent DEBs (Ubuntu 22.04/24.04), Agent MSI (Windows), built in isolated Podman containers |
| **Rebrand** | Protocol-safe rename Wazuh → DefSIEM (paths, services, SELinux, RPM `Provides/Obsoletes` for in-place migration), systemd hardening |
| **Supply chain** | Reproducible source archive (`SOURCE_DATE_EPOCH`), SPDX SBOMs (Syft), vulnerability gate (Grype), GPG/Authenticode signing, `SHA256SUMS`, SLSA v1 provenance |
| **Data platform** | 3-node DC + 3-node DR OpenSearch, CCR over mTLS with WAN bandwidth guardrails, ISM hot (6 months) → warm → cold, external REST API, auto-provisioned Dashboards |
| **Operations** | Checkpointed/resumable builds, run lock, health `status` probe, guarded DR promotion (failover), diagnostics bundle on failure |
| **Quality gates** | shellcheck, yamllint, kubeconform, actionlint, architecture-conformance tests, gitleaks, Trivy IaC scan, full kind/Podman E2E |

## Architecture

```mermaid
flowchart LR
  subgraph K8s["kind cluster (Podman)"]
    subgraph DC["namespace: defsiem-dc"]
      A[DefSIEM Agent] -- "1514/tcp events<br/>1515/tcp enrol" --> M[DefSIEM Manager]
      M -- alerts.json --> V[(emptyDir)]
      V --> F[Fluent Bit sidecar]
      F -- "HTTPS, least-privilege user" --> O1[(OpenSearch DC x3<br/>hot / warm / cold)]
      D[Dashboards<br/>DefSIEM Overview] --> O1
    end
    subgraph DR["namespace: defsiem-dr"]
      O2[(OpenSearch DR x3<br/>CCR followers)]
    end
    O1 == "CCR over mTLS :9300<br/>compressed, rate-limited" ==> O2
  end
  T[Third-party tools] -- "REST NodePort 30920" --> O1
  U[Analysts] -- "NodePort 30561" --> D
```

Details: [docs/architecture.md](docs/architecture.md) · Runbook: [docs/operations.md](docs/operations.md) · Security: [SECURITY.md](SECURITY.md)

## Quick start

**Host:** Rocky Linux / RHEL / AlmaLinux 8 or 9 (Ubuntu 22.04+ also works), rootful Podman.

```bash
sudo dnf install -y podman git tar sed util-linux jq    # Ubuntu: apt install podman uuid-runtime jq
git clone https://github.com/dramitsinghindia/defsiem.git && cd defsiem
make test                         # hermetic checks, ~5 seconds, no root needed
sudo ./defsiem_build.sh           # full pipeline: build -> SBOM -> sign -> E2E
```

Artifacts land in `output/`:

| Path | Contents |
|---|---|
| `output/rpms/manager/`, `output/rpms/agents/el{8,9,10}/` | RPM packages |
| `output/debs/ubuntu{2204,2404}/` | DEB packages (+ `.asc` when signed) |
| `output/windows/` | Agent MSI (Authenticode-signed when configured) |
| `output/sbom/` | `*.spdx.json` SBOMs and `*.grype.json` vulnerability reports |
| `output/SHA256SUMS[.asc]`, `output/provenance/slsa-provenance.json` | Integrity and provenance |

### Targets

| `--target` | Runs |
|---|---|
| `all` *(default)* | Every phase below |
| `source` | Clone upstream, rebrand, reproducible source archive |
| `manager` / `agents` / `windows` | Package builds for that family |
| `sbom` | SBOM generation and vulnerability gate |
| `sign` | Signing (if enabled), checksums, SLSA provenance |
| `smoke` | Geo-distributed HA E2E on kind/Podman (needs manager + EL9 agent RPMs) |

Other flags: `--resume` (default), `--force-restart`, `--clean`, `--version`, `--help`.
Every phase is checkpointed — re-running after a failure resumes where it stopped.

### Configuration

All settings live in [`build_settings.conf`](build_settings.conf) (upstream tag, brand, targets,
pinned images, scanners). **Secrets are read only from the environment** and only when signing:

| Variable | Used for |
|---|---|
| `DEFSIEM_GPG_KEY_ID` | RPM signing, DEB detached signatures, `SHA256SUMS.asc` |
| `DEFSIEM_WIN_CERT_PASS` | Authenticode PKCS#12 password for the MSI |
| `QA_KEEP_CLUSTER=1` | Keep the kind cluster after `--target smoke` for debugging |

## Kubernetes deployment

Manifests are Kustomize bases with a production overlay:

```bash
kubectl apply -f deploy/k8s/00-namespaces.yaml
kubectl apply -k deploy/k8s/dc                      # QA sizing (512m heap, 5Gi)
kubectl apply -k deploy/k8s/overlays/production/dc  # production sizing (8g heap, 500Gi)
```

Site configuration and operations are driven by `lib/setup_opensearch.sh`:

```bash
export OPENSEARCH_PASSWORD=...                       # never on argv
lib/setup_opensearch.sh --role dc     --url https://dc:9200 --cacert ca.pem --dashboards-url https://dash:5601
lib/setup_opensearch.sh --role dr     --url https://dr:9200 --cacert ca.pem --leader-seeds dc-0:9300,dc-1:9300
lib/setup_opensearch.sh --role status --url https://dr:9200 --cacert ca.pem      # exit 2 when degraded
lib/setup_opensearch.sh --role dr-promote --url https://dr:9200 --cacert ca.pem --confirm   # failover
```

## Development

```bash
make lint        # shellcheck + yamllint
make validate    # kubeconform on every kustomization
make test        # unit, PKI, supply-chain and architecture-conformance tests
make e2e         # sudo: full kind/Podman E2E (≈8–10 GB RAM)
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Changes are tracked in [CHANGELOG.md](CHANGELOG.md).

## Licensing

The build suite in this repository is licensed under the [GNU AGPL v3](LICENSE). Packages it produces
are derivative works of Wazuh and remain under Wazuh's license (GPLv2). See [NOTICE](NOTICE).
"Wazuh" is a trademark of Wazuh, Inc.; DefSIEM is not affiliated with or endorsed by Wazuh, Inc.
