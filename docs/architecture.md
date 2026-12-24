# DefSIEM architecture

## 1. Components

| Component | Code | Role |
|---|---|---|
| Agent | `src/defsiem/agent/` | Collects on Linux and Windows endpoints and delivers over mTLS with an on-disk spool; Windows Event Log reader and native service host via `ctypes` (no extra dependencies) |
| Server | `src/defsiem/server/` | Listeners, pipeline, detection, store, REST API and console |
| Decoders | `src/defsiem/decoders/` | Raw text / Windows event XML → normalised event |
| Engine | `src/defsiem/engine/` | Rule compiler and correlation state machine |
| Rules | `src/defsiem/rules/*.yml` | Built-in detection content (57 rules, 23 of them Windows) |
| Intel | `src/defsiem/intel.py` | Offline IOC store |
| Air-gap | `src/defsiem/airgap.py` | Signed bundle create / verify / apply |
| PKI | `src/defsiem/pki.py` | CA, server and agent certificate issuance |
| Store | `src/defsiem/store.py` | SQLite (WAL): alerts, triage, cases, agents, users, audit |
| Outputs | `src/defsiem/outputs.py` | NDJSON files (for Fluent Bit) and direct OpenSearch bulk |

Everything is one Python package with one CLI (`defsiem`) and one container image. The server and agent
roles are selected by the command.

## 2. Data flow

```mermaid
sequenceDiagram
  participant A as Agent
  participant S as Server (1514/1515)
  participant P as Pipeline
  participant E as Engine
  participant O as Store / outputs
  A->>S: enroll {token, CSR} (TLS, 1515)
  S-->>A: agent certificate (CN=agent id, OU=Agents)
  A->>S: hello (mTLS, 1514)
  S-->>A: welcome
  loop every flush interval
    A->>S: batch {seq, records[]}
    alt queue has room
      S->>P: enqueue records (agent identity from certificate)
      S-->>A: ack {seq}
      A->>A: delete acked records from spool
    else queue full
      S-->>A: busy {retry_after}
    end
  end
  P->>E: decoded event
  E->>O: alerts (SQLite + alerts.json) and event (events.json)
```

**Identity is asserted by the server, not by the agent.** The agent ID comes from the verified client
certificate, and the server stamps `agent.id`, `agent.name` and `agent.ip` onto every event. A revoked
agent, an unknown certificate, or a certificate replaced by re-enrollment (fingerprint mismatch) is
refused before any data is read.

**Delivery is at-least-once.** Records stay in the agent's SQLite spool until the server acknowledges
the batch that carried them. The spool is bounded: when full, it drops the oldest records and counts
them, so a long outage cannot fill the disk. When an idle agent sees the server close the socket, it
reconnects immediately, with exponential back-off from 1 s to 60 s.

**Back-pressure instead of loss.** A full server pipeline answers `busy`, and the agent keeps the data
and retries. Syslog cannot be paced, so overflow there is counted in the `queue_dropped` metric.

## 3. Detection engine

* Rules compile once into closures. Evaluating an event costs one pass over the enabled rules.
* **Threshold** state is a sliding window per (rule, group key). With `distinct`, it counts unique
  values (password spraying, port scans) instead of events.
* **Sequence** state is a small state machine per (rule, group key). Steps can require counts (for
  example "5 failures, then a success") and the whole chain must finish within its time window.
* **Suppression** is per entity (`suppress_by`), so one noisy source never mutes another.
* Correlation keys per rule are capped (100,000), and housekeeping expires stale state every minute.
  Memory therefore grows with the number of active attackers, not with event volume.
* Correlation uses **event time** when an event has one, so replaying old logs (`defsiem rules test`)
  behaves exactly like live traffic.
* A rule that raises an exception is logged and skipped. It never stops the pipeline.

Rule language reference: [rules.md](rules.md).

## 4. Event and alert schema

Events use ECS-style dotted names. The most important fields:

`@timestamp`, `event.{id,module,dataset,action,outcome,category,original}`, `host.hostname`,
`source.{ip,port}`, `destination.{ip,port}`, `user.name`, `user.target.name`, `process.{name,pid,command_line}`,
`file.{path,hash.sha256,...}`, `url.{original,decoded,path}`, `http.*`, `agent.{id,name,ip}`,
`observer.{ip,site}`, `log.syslog.*`.

An alert wraps the event that triggered it:

```json
{
  "@timestamp": "2026-12-24T05:00:08.000+0000", "timestamp": "...", "id": "…", "kind": "alert",
  "site": "dc", "status": "new",
  "rule": {"id": "DS-AUTH-1003", "name": "SSH brute force", "level": 10, "severity": "high",
           "mitre": {"tactics": ["TA0006"], "techniques": ["T1110.001"]}, "summary": "SSH brute force from 203.0.113.50"},
  "correlation": {"type": "threshold", "group": "203.0.113.50", "count": 8, "span_seconds": 7.0},
  "agent": {...}, "host": {...}, "source": {...}, "user": {...},
  "full_log": "<raw line>", "data": {<normalised event>}
}
```

Severity is derived from level: 0–3 info, 4–6 low, 7–9 medium, 10–12 high, 13–15 critical.

## 5. Storage tiers

| Tier | Holds | Retention |
|---|---|---|
| Server SQLite | Alerts and their triage state, notes, cases, agents, users, audit | `retention.alerts_days` (default 400) |
| Server NDJSON files | Alerts and events for shipping; rotated by size | Local buffer |
| OpenSearch DC | `defsiem-alerts-*`, `defsiem-events-*`, daily indices | ISM: hot 180 d → warm → cold 365 d |
| OpenSearch DR | CCR followers of both index families | Same; promoted on failover |

## 6. Kubernetes reference deployment

```mermaid
flowchart LR
  subgraph dc["namespace defsiem-dc"]
    AG[defsiem-agent] -- "1514 mTLS" --> S[defsiem-server]
    S --- V[(emptyDir /var/defsiem/logs)] --- FB[fluent-bit sidecar]
    FB --> O1[(opensearch-dc ×3)]
    D[Dashboards] --> O1
  end
  subgraph dr["namespace defsiem-dr"]
    O2[(opensearch-dr ×3)]
  end
  O1 == "CCR mTLS 9300" ==> O2
  U[Analysts] -- "NodePort 30443" --> S
  T[Tools] -- "NodePort 30920" --> O1
```

The server and agent pods run as UID 10001 with read-only root filesystems, no Linux capabilities, the
seccomp `RuntimeDefault` profile, and no service-account token. A NetworkPolicy limits the agent and
enrollment ports to the DefSIEM namespaces.

OpenSearch specifics (mTLS trust model, ISM tiers, CCR bandwidth guardrails) are described in
[operations.md](operations.md).

## 7. Trust boundaries

| Boundary | Control |
|---|---|
| Endpoint → server | mTLS; CA-pinned on both sides; per-agent certificate; revocation; server-side identity stamping |
| Enrollment | TLS with a pinned CA; hashed, expiring, use-limited tokens; failed attempts are rate-limited per source and audited |
| Analyst → console | HTTPS; scrypt password hashes with a password policy; short-lived HS256 JWT; RBAC on every route; audit log; strict CSP; no third-party assets |
| Content updates | Ed25519 signature over the manifest; per-file SHA-256; no unlisted or unsafe members; monotonic sequence; rules are compiled before anything is installed; atomic directory swap |
| Server → OpenSearch | TLS with a pinned CA; the least-privilege `defsiem-ingest` user can only create and write DefSIEM indices |
| DC ↔ DR | OpenSearch transport mTLS, shared CA, node-DN allowlist |
