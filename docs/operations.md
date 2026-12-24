# DefSIEM Operations Runbook

All commands assume `export OPENSEARCH_PASSWORD=...` and `CA=/path/to/ca.pem`. Secrets are never
passed on the command line.

## Health checks

```bash
lib/setup_opensearch.sh --role status --url https://<dc>:9200 --cacert "$CA"
lib/setup_opensearch.sh --role status --url https://<dr>:9200 --cacert "$CA"
```

The probe reports:
* cluster health;
* which node holds which tier;
* each remote cluster link;
* the state of every CCR follower;
* the ISM state of every alert index.

Exit codes are `0` healthy, `2` degraded and `1` on errors, so the probe works as a cron or
monitoring check.

| Symptom | Likely cause | Action |
|---|---|---|
| `remote=dc-leader connected=false` | transport 9300 blocked, cert expired, DN not in `nodes_dn` | check NetworkPolicy, `openssl x509 -enddate`, OpenSearch logs for `SSLHandshakeException` |
| `replication=PAUSED` | leader unavailable or a follower error | `GET _plugins/_replication/<idx>/_status`, then `POST _plugins/_replication/<idx>/_resume` |
| `ism ... failed=true` | allocation impossible (no node carries that tier) | `GET _plugins/_ism/explain/<idx>`, fix capacity, then `POST _plugins/_ism/retry/<idx>` |
| status `yellow` in QA | replicas on single-node tiers | expected with `--hot-replicas 0`; in production use ≥2 nodes per tier |

## Disaster recovery: failover to DR

Use this when the DC is lost or must be evacuated.

1. **Confirm the DC is really down** and fence it: stop Fluent Bit writing to it so the two sites
   cannot split-brain.
2. **Promote DR**. This is irreversible: followers become ordinary writable indices.

   ```bash
   lib/setup_opensearch.sh --role dr-promote --url https://<dr>:9200 --cacert "$CA" --confirm
   ```

3. **Give DR the primary configuration**: ISM policy, index template and ingest identity. Add
   `--dashboards-url` if a Dashboards instance points at DR.

   ```bash
   DEFSIEM_INGEST_PASSWORD=... lib/setup_opensearch.sh --role dc --url https://<dr>:9200 --cacert "$CA"
   ```

4. **Repoint ingestion.** Set `OPENSEARCH_HOST` in the Manager's Fluent Bit sidecar to the DR
   Service, then restart the sidecar:

   ```bash
   kubectl -n defsiem-dc set env deploy/defsiem-manager -c fluent-bit \
     OPENSEARCH_HOST=opensearch-dr.defsiem-dr.svc.cluster.local
   ```

5. Verify with `--role status` and a test search on `defsiem-alerts-*`.

## Failback (DR → rebuilt DC)

CCR cannot reverse an existing follower, so failback means re-seeding:

1. Rebuild the DC cluster empty.
2. Run `--role dr` against the **DC**, with `--leader-seeds` pointing at the DR transport. DC now
   follows DR.
3. When DC is `SYNCING`, fence DR writes, run `--role dr-promote --confirm` against DC, and then
   `--role dc` against DC.
4. Re-establish the normal direction: wipe the DR indices, then run `--role dr` against DR.

## Certificate rotation

1. Issue new leaf certificates from the **same Root CA**, with the same DNs and SANs. In QA, see
   `_qa_generate_pki` in `lib/qa_tests.sh`.
2. Update the `opensearch-certs` Secret in each namespace, e.g.
   `kubectl create secret generic ... --dry-run=client -o yaml | kubectl apply -f -`.
3. Roll each site one node at a time. The PDB `maxUnavailable: 1` enforces this.

   ```bash
   kubectl -n defsiem-dc rollout restart statefulset/opensearch-dc
   kubectl -n defsiem-dc rollout status  statefulset/opensearch-dc
   ```

4. Rotating the **Root CA** means a transition bundle: add the new CA to `ca.pem` everywhere first,
   then roll the leaf certificates, then remove the old CA.

## Capacity and tuning

* **Heap:** at most 50% of the container memory limit, and below 31g. The production overlay uses 8g
  of 16Gi.
* **Tiers:** QA has one node per tier. In production, scale each tier to ≥2 nodes and raise
  `--hot-replicas` / `--warm-replicas` to 1.
* **WAN:** set `--max-bytes-per-sec` to about 50–70% of the guaranteed DC↔DR bandwidth. During a large
  bootstrap, lower `--max-file-chunks` to 1.
* **Retention:** change `--hot-age` / `--cold-age` and re-run `--role dc`. The ISM policy update is
  idempotent (uses `if_seq_no`).

## E2E debugging

```bash
sudo QA_KEEP_CLUSTER=1 SMOKE_TESTS=1 ./defsiem_build.sh --target smoke
# The run prints the kubeconfig path (a private mktemp dir, e.g. /tmp/defsiem-qa.XXXXXX/kubeconfig)
sudo kubectl --kubeconfig /tmp/defsiem-qa.XXXXXX/kubeconfig get pods -A
sudo KIND_EXPERIMENTAL_PROVIDER=podman kind delete cluster --name defsiem-qa   # when finished
```

On any failure, the test writes pod descriptions, logs and events to
`output/qa-k8s-diagnostics/<timestamp>/` before tearing the cluster down.
