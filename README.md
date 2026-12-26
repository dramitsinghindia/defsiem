# DefSIEM

**Security information and event management for closed, captive and air-gapped networks.**

[![CI](https://github.com/dramitsinghindia/defsiem/actions/workflows/ci.yml/badge.svg)](https://github.com/dramitsinghindia/defsiem/actions/workflows/ci.yml)
[![Release](https://github.com/dramitsinghindia/defsiem/actions/workflows/release.yml/badge.svg)](https://github.com/dramitsinghindia/defsiem/actions/workflows/release.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

DefSIEM collects security telemetry from endpoints and network devices, normalises it, detects attacks
with a correlation engine mapped to MITRE ATT&CK, and gives analysts a console to triage alerts and run
cases. It is built for networks with **no internet connectivity**: nothing phones home, the console has
no external assets, and rules, threat intelligence and software updates cross the air gap as
**cryptographically signed offline bundles**.

## Capabilities

| Area | What DefSIEM does |
|---|---|
| **Collection** | Endpoint agent for **Linux and Windows**: log files (rotation- and truncation-aware), journald, **Windows Event Log** (Security, System, PowerShell, Sysmon, Defender) with crash-safe bookmarks, file integrity monitoring, host inventory. Windows agent runs as a native service under a least-privilege virtual account. Syslog receiver (RFC 3164/5424, UDP/TCP/TLS) for firewalls, switches, appliances and Kavach EDR. |
| **Transport** | Agent ↔ server over **mutual TLS** with per-agent certificates. Agents enroll with one-time tokens; private keys never leave the endpoint. On-disk spool gives at-least-once delivery through outages, and the server applies back-pressure. Agents can be revoked instantly. |
| **Normalisation** | Decoders for Windows events (logons, Kerberos/NTLM, process creation, account/group changes, services, tasks, log clearing, Sysmon, PowerShell, Defender), sshd, PAM, sudo, su, account management, netfilter/iptables, web access logs, JSON and key=value appliance logs → ECS-style fields (`source.ip`, `user.name`, `event.action`…). |
| **Detection** | YAML rule language with nested `all`/`any`/`not` conditions; 14 operators (regex, CIDR, numeric, IOC…); **threshold**, **distinct-count** and **ordered-sequence** correlation; per-entity suppression; severity levels and MITRE ATT&CK mapping. **60 built-in rules**: 34 cross-platform/Linux, 23 Windows and 3 for Kavach EDR alerts (brute force, password spraying, Kerberoasting, compromise after brute force, privilege escalation, persistence, credential dumping, suspicious PowerShell, LOLBins, ransomware precursors, log clearing, FIM, port scans, web attacks, boundary breaches, threat intel, agent tampering). |
| **Threat intel** | Offline IOC store (IP/CIDR, domain with subdomain match, file hash, URL) fed by signed bundles. |
| **Analyst console** | Dashboard, alert queue with filters, alert detail with raw log and normalised event, triage workflow, notes, cases, agent fleet, rule catalogue with a **live rule tester**, administration and audit log. Served by the server itself; no internet needed. |
| **API** | REST API (`/api/v1`) with JWT sessions and role-based access (viewer / analyst / admin), full audit trail, Prometheus `/metrics`, OpenAPI schema. |
| **Air-gap ops** | Ed25519-signed bundles with replay protection, path-traversal and tamper checks, and atomic install. Offline installers for RHEL 8/9 and Ubuntu 22.04/24.04 that install with `pip --no-index`; a self-contained Windows agent zip with embedded Python (nothing to pre-install). OCI image archive for disconnected registries. |
| **Scale & resilience** | OpenSearch backend: 3-node primary (DC) + 3-node disaster-recovery (DR) clusters, cross-cluster replication over mTLS with WAN bandwidth guardrails, hot (6 months) → warm → cold lifecycle, guarded DR failover. |

## Architecture

```mermaid
flowchart LR
  subgraph EP["Endpoints"]
    AG[DefSIEM agent - Linux<br/>files · journald · FIM · inventory]
    AW[DefSIEM agent - Windows service<br/>Event Log · Sysmon · FIM · inventory]
  end
  ND[Firewalls / switches / appliances] -- "syslog 5514 udp/tcp" --> SRV
  AG -- "mTLS 1514 (acked batches)<br/>enrollment 1515" --> SRV
  AW -- "mTLS 1514" --> SRV
  subgraph SRV["DefSIEM server"]
    DEC[Decoders] --> ENG[Detection engine<br/>rules · correlation · IOCs] --> ST[(Alerts · cases · agents<br/>SQLite)]
    API[Console + REST API 8443]
  end
  SRV -- "alerts.json / events.json" --> FB[Fluent Bit sidecar]
  FB -- HTTPS --> DC[(OpenSearch DC ×3<br/>hot / warm / cold)]
  DC == "CCR over mTLS :9300" ==> DR[(OpenSearch DR ×3)]
  BUN[Signed offline bundle<br/>rules · intel · packages] -. "USB / data diode" .-> API
```

Read more: [architecture](docs/architecture.md) · [Windows](docs/windows.md) · [Kavach EDR](docs/kavach.md) · [rule language](docs/rules.md) ·
[air-gap operations](docs/airgap.md) · [operations runbook](docs/operations.md) · [security](SECURITY.md)

## Quick start (single host, 5 minutes)

```bash
python3 -m venv /opt/defsiem && /opt/defsiem/bin/pip install .        # or the offline installer below
export PATH=/opt/defsiem/bin:$PATH

# server
cp packaging/config/server.yml /etc/defsiem/server.yml                  # edit listen/outputs as needed
read -rsp 'Initial admin password: ' DEFSIEM_ADMIN_PASSWORD && export DEFSIEM_ADMIN_PASSWORD
defsiem server run -c /etc/defsiem/server.yml &                         # console: https://<host>:8443
defsiem server token -c /etc/defsiem/server.yml --uses 10                # prints an enrollment token

# agent (on each endpoint; copy /var/lib/defsiem/pki/ca.pem from the server)
DEFSIEM_ENROLLMENT_TOKEN=<token> defsiem agent enroll -c /etc/defsiem/agent.yml
defsiem agent run -c /etc/defsiem/agent.yml
```

On air-gapped hosts, use the offline installer instead. It verifies its own checksums, installs without
network access, and sets up a hardened systemd unit:

```bash
tar xzf defsiem-1.0.0-el9-x86_64.tar.gz && cd defsiem-1.0.0-el9
sudo ./install.sh --role server        # or --role agent
```

Windows endpoints (elevated PowerShell, offline; see [docs/windows.md](docs/windows.md)):

```powershell
.\install.ps1 -Server siem.corp.local -CaCert .\ca.pem -TokenFile .\token.txt
```

### Try detection without deploying anything

```bash
defsiem rules validate                                   # list the 60 built-in rules
defsiem rules test --logs /var/log/secure                # replay a log file through every rule
defsiem decode < sample.log                              # see the normalised events
```

## Building and releasing

`defsiem_build.sh` drives everything in throwaway Podman containers:

| `--target` | Produces |
|---|---|
| `test` | pytest suite (unit, API, in-process mTLS end-to-end) |
| `wheel` | `output/dist/defsiem-<v>-py3-none-any.whl` + sdist (reproducible) |
| `offline` | `output/offline/defsiem-<v>-<os>-<arch>.tar.gz` for el8, el9, ubuntu2204, ubuntu2404, each proven by a `--no-index` install on a clean target image |
| `image` | `output/images/defsiem-<v>-<arch>.oci.tar` (`podman load -i`) |
| `sbom` | SPDX SBOMs and Grype reports; fails on critical vulnerabilities |
| `sign` | `SHA256SUMS`, GPG detached signatures (if configured), SLSA v1 provenance |
| `smoke` | Full kind/Podman E2E: agent → server → Fluent Bit → OpenSearch DC → CCR → DR |
| *(Windows)* | `packaging/windows/build.ps1` → `defsiem-agent-<v>-windows-amd64.zip`, verified by a service-install E2E on Windows Server 2022 in CI |
| `all` | All of the above |

```bash
make check       # lint + schema validation + all tests (no root needed)
sudo ./defsiem_build.sh --target all
```

Pushing a version tag (`vX.Y.Z`) runs the same pipeline in GitHub Actions and publishes a release.

## Repository layout

```
src/defsiem/          the product: agent, server, decoders, engine, rules, console, air-gap tooling
packaging/            Linux offline installer, systemd units, Windows package + installer
Containerfile         server/agent OCI image
deploy/k8s/           Kustomize: OpenSearch DC/DR, DefSIEM server + agent, production overlays
lib/                  build, SBOM, signing, OpenSearch site setup, kind E2E
tests/unit/           pytest (72 tests incl. real mTLS end-to-end and the real Windows Event Log API on Windows)
tests/windows/        Windows service E2E (real 4625/7045 events -> detections)
tests/                build-suite and Kubernetes architecture conformance tests
docs/                 architecture, rules, air-gap, operations
```

## License

GNU Affero General Public License v3.0, see [LICENSE](LICENSE). Third-party components DefSIEM deploys
alongside it (OpenSearch, Fluent Bit) keep their own licenses, see [NOTICE](NOTICE).
