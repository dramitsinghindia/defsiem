# DefSIEM Architecture

## 1. Build pipeline

```mermaid
flowchart LR
  C[Clone upstream tag] --> R[Protocol-safe rebrand] --> S[Reproducible source tar]
  S --> B1[RPM EL8/9/10] & B2[DEB 22.04/24.04] & B3[MSI]
  B1 & B2 & B3 --> SB[Syft SBOM] --> G[Grype gate]
  G --> SG[Sign + SHA256SUMS + SLSA v1] --> E2E[kind/Podman geo-HA E2E]
```

| Phase | Module | Checkpoint |
|---|---|---|
| 2 Clone | `defsiem_build.sh` | `cloned` |
| 3 Rebrand | `lib/rebrand.sh` | `rebranded` |
| 4 Source archive | `defsiem_build.sh` | `source_archived` |
| 5 Packages | `lib/container_rpm.sh`, `lib/container_deb.sh`, `lib/container_windows.sh` | `rpm_<os>_<type>`, `deb_<os>`, `windows_msi` |
| 6 SBOM / scan | `lib/security_sbom.sh` | `sbom_scan` |
| 7 Sign / provenance | `lib/signing.sh` | `signing` |
| 8 E2E | `lib/qa_tests.sh` | `qa_integration` |

Checkpoints live in `defsiem_build/.build_state/`. A change to `build_settings.conf` (SHA-256 drift
detection) invalidates them. `flock` prevents two concurrent runs on one workspace.

**Reproducibility:** the source archive is created with a fixed `SOURCE_DATE_EPOCH`, sorted entries,
normalised ownership and no VCS metadata, so identical inputs give an identical `sha256`.

## 2. Data platform

### Topology

| Site | Namespace | Nodes | Tiers (`node.attr.temp`) | Exposure |
|---|---|---|---|---|
| DC (primary) | `defsiem-dc` | 3 | `-0` hot, `-1` warm, `-2` cold | REST NodePort `30920`, Dashboards NodePort `30561` |
| DR (follower) | `defsiem-dr` | 3 | same layout | headless Service only |

Each StatefulSet clamps the heap (`-Xms512m -Xmx512m`) and sets `bootstrap.memory_lock=true`. The
container starts as root only to raise `RLIMIT_MEMLOCK`, then drops to UID 1000. The production overlay
(`deploy/k8s/overlays/production/`) raises this to an 8g heap, 16Gi memory and 500Gi storage.

### Trust model (mTLS)

* One Root CA signs all certificates. Node certificates carry `serverAuth`+`clientAuth` and SANs for
  every Service and pod FQDN.
* Transport (9300) accepts only peers whose DN matches
  `plugins.security.nodes_dn: CN=opensearch-*,OU=Nodes,O=DefSIEM,L=QA,C=US`. This is what authorises DR
  nodes to open CCR connections to DC.
* The Dashboards certificate uses `OU=Dashboards`, so it can never join the transport layer.
* Hostname verification is disabled on transport because sniffed CCR connections use pod IPs. Identity
  is still enforced cryptographically through the CA plus the DN allowlist.
* NetworkPolicies allow 9300 only from OpenSearch pods in the two site namespaces.

### Ingestion

The Manager writes `/var/defsiem/logs/alerts/alerts.json` into an `emptyDir` it shares with a
**Fluent Bit sidecar**. Sidecar properties:

* read-only root filesystem, every capability dropped except `DAC_READ_SEARCH`;
* tail position database and filesystem buffering, so restarts don't lose or duplicate alerts;
* deterministic document IDs (`Generate_ID`), so retries are idempotent;
* writes as `defsiem-ingest`, a role allowed only to create and index into `defsiem-alerts-*`.

### Lifecycle (ISM `defsiem-alerts-lifecycle`)

Indices are daily (`defsiem-alerts-YYYY.MM.DD`), so an index's age equals its data age.

| State | Entered at | Actions |
|---|---|---|
| hot | creation | allocate `temp=hot` |
| warm | **180d** (6 months; ISM only supports d/h/m/s units) | read-only, replicas → N, allocate `temp=warm`, force-merge to 1 segment |
| cold | 365d | allocate `temp=cold` |

### Cross-cluster replication

* The DR registers DC as remote alias `dc-leader` in `sniff` mode, with `transport.compress=true`.
* An auto-follow rule replicates every new `defsiem-alerts-*` index.
* WAN guardrails:

  | Setting | Value |
  |---|---|
  | `indices.recovery.max_bytes_per_sec` | 20mb |
  | CCR recovery `chunk_size` | 4mb |
  | `max_concurrent_file_chunks` | 2 |
  | `ops_batch_size` | 20000 |
  | `concurrent_readers_per_shard` | 1 |

  Network-level QoS remains the hard ceiling.

## 3. Repository layout

```
defsiem_build.sh            orchestrator (targets, checkpoints, lock)
build_settings.conf         configuration (no secrets)
lib/                        build, scan, sign, OpenSearch setup, E2E modules
deploy/k8s/{dc,dr,defsiem}  Kustomize bases
deploy/k8s/overlays/        production sizing
deploy/k8s/images/          Manager/Agent QA image definitions
tests/                      hermetic tests + architecture-conformance checks
.github/workflows/          CI (every push) and Release (tags)
docs/                       architecture and operations
```
