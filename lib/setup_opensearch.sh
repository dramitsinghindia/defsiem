#!/usr/bin/env bash
# =============================================================================
# lib/setup_opensearch.sh - DefSIEM Geo-Distributed OpenSearch Site Bootstrap
# -----------------------------------------------------------------------------
# Execute:  OPENSEARCH_PASSWORD=... bash lib/setup_opensearch.sh --role ROLE [opts]
#   dc          primary: ISM, index template, ingest identity, Dashboards objects
#   dr          follower: remote cluster, bandwidth guardrails, CCR auto-follow
#   status      read-only health/replication/ISM report (safe for monitoring)
#   dr-promote  DISASTER FAILOVER: stop CCR and make DR indices writable
#               (irreversible; requires --confirm)
# Sourced:  defsiem_build.sh sources every lib/*.sh. When sourced, this file only
#           defines functions (sos_* namespace); sos_main is guarded below.
#
# Secrets are NEVER accepted on argv (visible in `ps`):
#   OPENSEARCH_PASSWORD      (required)  password of --user
#   DEFSIEM_INGEST_PASSWORD  (dc, opt.)  password for the least-privilege
#                                        Fluent Bit writer (--ingest-user)
# All requests are idempotent: re-running converges instead of failing.
# =============================================================================
set -euo pipefail

# ---- Logging (reuse lib/logging.sh when sourced, standalone otherwise) ------
sos_info() {
    if declare -F log_info >/dev/null; then log_info "[setup_opensearch] $*"
    else printf '[INFO] %s - [setup_opensearch] %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"; fi
}
sos_ok() {
    if declare -F log_success >/dev/null; then log_success "[setup_opensearch] $*"
    else printf '[SUCCESS] %s - [setup_opensearch] %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"; fi
}
sos_warn() {
    if declare -F log_warn >/dev/null; then log_warn "[setup_opensearch] $*"
    else printf '[WARN] %s - [setup_opensearch] %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*" >&2; fi
}
sos_die() {
    printf '[ERROR] %s - [setup_opensearch] %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
    if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
        local msg="$*"
        echo "::error title=setup_opensearch::${msg//$'\n'/%0A}"
    fi
    exit 1
}

# ---- Defaults ---------------------------------------------------------------
sos_defaults() {
    SOS_ROLE=""
    SOS_URL=""
    SOS_USER="admin"
    SOS_CACERT=""
    SOS_TIMEOUT=600
    # DC
    SOS_DASHBOARDS_URL=""
    SOS_INDEX_PATTERN="defsiem-alerts-*"
    SOS_EVENTS_PATTERN="defsiem-events-*"
    SOS_EVENTS_TEMPLATE_NAME="defsiem-events"
    SOS_EVENTS_AUTOFOLLOW_NAME="defsiem-events-autofollow"
    SOS_INDEX_PATTERN_ID="defsiem-alerts"
    SOS_ISM_POLICY_ID="defsiem-alerts-lifecycle"
    SOS_TEMPLATE_NAME="defsiem-alerts"
    SOS_HOT_AGE="180d"
    SOS_COLD_AGE="365d"
    SOS_HOT_REPLICAS=0
    SOS_WARM_REPLICAS=0
    SOS_INGEST_USER="defsiem-ingest"
    # DR
    SOS_LEADER_ALIAS="dc-leader"
    SOS_LEADER_SEEDS=""
    SOS_AUTOFOLLOW_NAME="defsiem-alerts-autofollow"
    SOS_CCR_ROLE="all_access"
    SOS_MAX_BYTES_PER_SEC="20mb"
    SOS_CHUNK_SIZE="4mb"
    SOS_MAX_FILE_CHUNKS=2
    SOS_OPS_BATCH_SIZE=20000
    SOS_READERS_PER_SHARD=1
    # Failover
    SOS_CONFIRM=0
    # Runtime
    SOS_TMP=""
    SOS_CURL_CFG=""
    SOS_STATUS="000"
    SOS_BODY=""
}

sos_usage() {
    cat <<'USAGE'
Usage: OPENSEARCH_PASSWORD=<pw> setup_opensearch.sh --role dc|dr|status|dr-promote --url <https://host:port> --cacert <ca.pem> [options]

Common:
  --role ROLE                   dc | dr | status | dr-promote (required)
  --url URL                     OpenSearch REST endpoint of THIS site (required)
  --cacert FILE                 Root CA used to verify the REST endpoint (required)
  --user NAME                   Admin user (default: admin)
  --timeout SECONDS             Max wait for readiness gates (default: 600)

DC (--role dc):
  --dashboards-url URL          OpenSearch Dashboards endpoint (omit to skip saved objects,
                                e.g. when re-running dc against a promoted DR site)
  --index-pattern PATTERN       Alert indices (default: defsiem-alerts-*)
  --events-pattern PATTERN      Normalised event indices (default: defsiem-events-*)
  --hot-age AGE                 Hot residency before warm (default: 180d = 6 months)
  --cold-age AGE                Index age at which warm -> cold (default: 365d)
  --hot-replicas N              Replicas while hot (default: 0; one hot node in QA)
  --warm-replicas N             Replicas in warm/cold (default: 0)
  --ingest-user NAME            Least-privilege Fluent Bit writer (default: defsiem-ingest)
                                Created only if DEFSIEM_INGEST_PASSWORD is exported.

DR (--role dr):
  --leader-alias NAME           Remote cluster alias for DC (default: dc-leader)
  --leader-seeds H:P[,H:P...]   DC transport seeds on 9300 (required for dr)
  --ccr-role ROLE               Role used for leader/follower CCR (default: all_access)
  --max-bytes-per-sec SIZE      Recovery/replication throttle (default: 20mb)
  --chunk-size SIZE             CCR bootstrap file chunk size (default: 4mb)
  --max-file-chunks N           Concurrent CCR file chunks (default: 2)
  --ops-batch-size N            Ops per CCR changes fetch (default: 20000)
  --readers-per-shard N         Concurrent CCR readers per shard (default: 1)

Status (--role status):          Prints cluster health, remote links, CCR follower
                                 state and ISM state; exit 2 if anything is unhealthy.

Failover (--role dr-promote):
  --leader-alias NAME           Remote alias whose followers are promoted (default: dc-leader)
  --confirm                     Required. Stops replication permanently: followers
                                become normal writable indices and cannot resume.
USAGE
}

sos_parse_args() {
    local value_opts='^(--role|--url|--cacert|--user|--timeout|--dashboards-url|--index-pattern|--events-pattern|--hot-age|--cold-age|--hot-replicas|--warm-replicas|--ingest-user|--leader-alias|--leader-seeds|--ccr-role|--max-bytes-per-sec|--chunk-size|--max-file-chunks|--ops-batch-size|--readers-per-shard)$'
    while [[ $# -gt 0 ]]; do
        if [[ "$1" =~ ${value_opts} && $# -lt 2 ]]; then
            sos_die "Option $1 requires a value"
        fi
        case "$1" in
            --role)              SOS_ROLE="${2:-}"; shift 2 ;;
            --url)               SOS_URL="${2:-}"; shift 2 ;;
            --cacert)            SOS_CACERT="${2:-}"; shift 2 ;;
            --user)              SOS_USER="${2:-}"; shift 2 ;;
            --timeout)           SOS_TIMEOUT="${2:-}"; shift 2 ;;
            --dashboards-url)    SOS_DASHBOARDS_URL="${2:-}"; shift 2 ;;
            --index-pattern)     SOS_INDEX_PATTERN="${2:-}"; shift 2 ;;
            --events-pattern)    SOS_EVENTS_PATTERN="${2:-}"; shift 2 ;;
            --hot-age)           SOS_HOT_AGE="${2:-}"; shift 2 ;;
            --cold-age)          SOS_COLD_AGE="${2:-}"; shift 2 ;;
            --hot-replicas)      SOS_HOT_REPLICAS="${2:-}"; shift 2 ;;
            --warm-replicas)     SOS_WARM_REPLICAS="${2:-}"; shift 2 ;;
            --ingest-user)       SOS_INGEST_USER="${2:-}"; shift 2 ;;
            --leader-alias)      SOS_LEADER_ALIAS="${2:-}"; shift 2 ;;
            --leader-seeds)      SOS_LEADER_SEEDS="${2:-}"; shift 2 ;;
            --ccr-role)          SOS_CCR_ROLE="${2:-}"; shift 2 ;;
            --max-bytes-per-sec) SOS_MAX_BYTES_PER_SEC="${2:-}"; shift 2 ;;
            --chunk-size)        SOS_CHUNK_SIZE="${2:-}"; shift 2 ;;
            --max-file-chunks)   SOS_MAX_FILE_CHUNKS="${2:-}"; shift 2 ;;
            --ops-batch-size)    SOS_OPS_BATCH_SIZE="${2:-}"; shift 2 ;;
            --readers-per-shard) SOS_READERS_PER_SHARD="${2:-}"; shift 2 ;;
            --confirm)           SOS_CONFIRM=1; shift ;;
            -h|--help)           sos_usage; exit 0 ;;
            *) sos_usage >&2; sos_die "Unknown argument: $1" ;;
        esac
    done
}

sos_validate() {
    local size_re='^[0-9]+(b|kb|mb|gb)$' age_re='^[0-9]+(d|h|m|s)$' int_re='^[0-9]+$'
    case "${SOS_ROLE}" in
        dc|dr|status|dr-promote) ;;
        *) sos_die "--role must be one of: dc, dr, status, dr-promote" ;;
    esac
    [[ "${SOS_URL}" =~ ^https:// ]] || sos_die "--url must be an https:// endpoint"
    SOS_URL="${SOS_URL%/}"
    [[ -r "${SOS_CACERT}" ]] || sos_die "--cacert '${SOS_CACERT}' is not readable"
    [[ -n "${OPENSEARCH_PASSWORD:-}" ]] || sos_die "OPENSEARCH_PASSWORD must be exported (never pass secrets on argv)"
    if [[ "${SOS_USER}" =~ [[:cntrl:]] ]]; then
        sos_die "--user must not contain control characters"
    fi
    if [[ "${OPENSEARCH_PASSWORD}" =~ [[:cntrl:]] ]]; then
        sos_die "OPENSEARCH_PASSWORD must not contain control characters"
    fi
    [[ "${SOS_TIMEOUT}" =~ ${int_re} ]] || sos_die "--timeout must be an integer"

    if [[ "${SOS_ROLE}" == "dc" ]]; then
        if [[ -n "${SOS_DASHBOARDS_URL}" ]]; then
            [[ "${SOS_DASHBOARDS_URL}" =~ ^https?:// ]] || sos_die "--dashboards-url must be an http(s):// URL"
            SOS_DASHBOARDS_URL="${SOS_DASHBOARDS_URL%/}"
        fi
        [[ "${SOS_HOT_AGE}" =~ ${age_re} ]]  || sos_die "--hot-age must look like 180d"
        [[ "${SOS_COLD_AGE}" =~ ${age_re} ]] || sos_die "--cold-age must look like 365d"
        [[ "${SOS_HOT_REPLICAS}" =~ ${int_re} ]]  || sos_die "--hot-replicas must be an integer"
        [[ "${SOS_WARM_REPLICAS}" =~ ${int_re} ]] || sos_die "--warm-replicas must be an integer"
    elif [[ "${SOS_ROLE}" == "dr-promote" ]]; then
        [[ "${SOS_LEADER_ALIAS}" =~ ^[a-z0-9_-]+$ ]] || sos_die "--leader-alias must match [a-z0-9_-]+"
        (( SOS_CONFIRM == 1 )) || sos_die "dr-promote is irreversible: re-run with --confirm"
    elif [[ "${SOS_ROLE}" == "dr" ]]; then
        [[ -n "${SOS_LEADER_SEEDS}" ]] || sos_die "--leader-seeds is required for --role dr"
        [[ "${SOS_LEADER_ALIAS}" =~ ^[a-z0-9_-]+$ ]] || sos_die "--leader-alias must match [a-z0-9_-]+"
        [[ "${SOS_MAX_BYTES_PER_SEC}" =~ ${size_re} ]] || sos_die "--max-bytes-per-sec must look like 20mb"
        [[ "${SOS_CHUNK_SIZE}" =~ ${size_re} ]]        || sos_die "--chunk-size must look like 4mb"
        [[ "${SOS_MAX_FILE_CHUNKS}" =~ ${int_re} ]]    || sos_die "--max-file-chunks must be an integer"
        [[ "${SOS_OPS_BATCH_SIZE}" =~ ${int_re} ]]     || sos_die "--ops-batch-size must be an integer"
        [[ "${SOS_READERS_PER_SHARD}" =~ ${int_re} ]]  || sos_die "--readers-per-shard must be an integer"
    fi
}

sos_require_tools() {
    local t
    for t in curl jq mktemp; do
        command -v "${t}" >/dev/null 2>&1 || sos_die "Required tool missing: ${t}"
    done
}

# ---- HTTP layer -------------------------------------------------------------
# Credentials go through a 0600 curl config file, never through argv.
sos_init_http() {
    SOS_TMP="$(mktemp -d)"
    chmod 700 "${SOS_TMP}"
    SOS_CURL_CFG="${SOS_TMP}/curl.cfg"
    local esc_user="${SOS_USER//\\/\\\\}" esc_pw="${OPENSEARCH_PASSWORD//\\/\\\\}"
    esc_user="${esc_user//\"/\\\"}"
    esc_pw="${esc_pw//\"/\\\"}"
    ( umask 077; printf 'user = "%s:%s"\n' "${esc_user}" "${esc_pw}" > "${SOS_CURL_CFG}" )
}

# sos_request METHOD URL [BODY_FILE|""] [EXTRA_HEADER ...]
# Sets SOS_STATUS / SOS_BODY. Returns non-zero only on transport failure.
sos_request() {
    local method="$1" url="$2" body_file="${3:-}"
    if [[ $# -ge 3 ]]; then shift 3; else shift $#; fi
    local -a args=(
        --silent --show-error --globoff
        --connect-timeout 10 --max-time 120
        --cacert "${SOS_CACERT}"
        --config "${SOS_CURL_CFG}"
        -X "${method}"
        -H 'Content-Type: application/json'
        -o "${SOS_TMP}/response.body"
        -w '%{http_code}'
    )
    local header
    for header in "$@"; do
        args+=(-H "${header}")
    done
    if [[ -n "${body_file}" ]]; then
        args+=(--data-binary "@${body_file}")
    fi
    SOS_STATUS="000"
    SOS_BODY=""
    local code
    if ! code="$(curl "${args[@]}" "${url}")"; then
        return 1
    fi
    SOS_STATUS="${code}"
    SOS_BODY="$(cat "${SOS_TMP}/response.body" 2>/dev/null || true)"
    return 0
}

sos_trunc() { local s="$1"; printf '%s' "${s:0:600}"; }

# sos_call: like sos_request, but any non-2xx is fatal.
sos_call() {
    local method="$1" url="$2"
    sos_request "$@" || sos_die "Transport failure: ${method} ${url}"
    if [[ ! "${SOS_STATUS}" =~ ^2[0-9][0-9]$ ]]; then
        sos_die "${method} ${url} -> HTTP ${SOS_STATUS}: $(sos_trunc "${SOS_BODY}")"
    fi
}

# ---- Readiness gates --------------------------------------------------------
sos_wait_for_cluster() {
    local deadline=$(( SECONDS + SOS_TIMEOUT )) health
    sos_info "Waiting for cluster at ${SOS_URL} (>= yellow, timeout ${SOS_TIMEOUT}s)..."
    while (( SECONDS < deadline )); do
        if sos_request GET "${SOS_URL}/_cluster/health?wait_for_status=yellow&timeout=10s" \
           && [[ "${SOS_STATUS}" == "200" ]]; then
            health="$(jq -r '.status // "unknown"' <<<"${SOS_BODY}" 2>/dev/null || echo unknown)"
            if [[ "${health}" == "green" || "${health}" == "yellow" ]]; then
                sos_ok "Cluster '$(jq -r '.cluster_name' <<<"${SOS_BODY}")' is ${health} ($(jq -r '.number_of_nodes' <<<"${SOS_BODY}") nodes)."
                return 0
            fi
        fi
        sleep 5
    done
    sos_die "Cluster at ${SOS_URL} not ready after ${SOS_TIMEOUT}s (last HTTP ${SOS_STATUS}: $(sos_trunc "${SOS_BODY}"))"
}

sos_wait_for_dashboards() {
    local deadline=$(( SECONDS + SOS_TIMEOUT )) state
    sos_info "Waiting for OpenSearch Dashboards at ${SOS_DASHBOARDS_URL} ..."
    while (( SECONDS < deadline )); do
        if sos_request GET "${SOS_DASHBOARDS_URL}/api/status" "" "osd-xsrf: true" \
           && [[ "${SOS_STATUS}" == "200" ]]; then
            state="$(jq -r '.status.overall.state // "green"' <<<"${SOS_BODY}" 2>/dev/null || echo unknown)"
            if [[ "${state}" == "green" ]]; then
                sos_ok "OpenSearch Dashboards is available."
                return 0
            fi
        fi
        sleep 5
    done
    sos_die "Dashboards not ready after ${SOS_TIMEOUT}s (last HTTP ${SOS_STATUS}: $(sos_trunc "${SOS_BODY}"))"
}

# =============================================================================
# DC ROLE
# =============================================================================

# Hot (180d) -> Warm -> Cold using node.attr.temp allocation filtering.
# Daily indices (defsiem-alerts-YYYY.MM.DD) make min_index_age == data age,
# so no rollover alias is required.
sos_dc_push_ism_policy() {
    local body="${SOS_TMP}/ism_policy.json"
    jq -n \
        --arg hot "${SOS_HOT_AGE}" \
        --arg cold "${SOS_COLD_AGE}" \
        --arg pattern "${SOS_INDEX_PATTERN}" \
        --arg events "${SOS_EVENTS_PATTERN}" \
        --argjson warm_replicas "${SOS_WARM_REPLICAS}" '
    def retry: {"count": 5, "backoff": "exponential", "delay": "10m"};
    {
      "policy": {
        "description": ("DefSIEM alert/event lifecycle: hot " + $hot + " -> warm -> cold at " + $cold),
        "default_state": "hot",
        "states": [
          {
            "name": "hot",
            "actions": [ { "retry": retry, "index_priority": { "priority": 100 } } ],
            "transitions": [ { "state_name": "warm", "conditions": { "min_index_age": $hot } } ]
          },
          {
            "name": "warm",
            "actions": [
              { "retry": retry, "read_only": {} },
              { "retry": retry, "replica_count": { "number_of_replicas": $warm_replicas } },
              { "retry": retry, "allocation": { "require": { "temp": "warm" }, "wait_for": true } },
              { "retry": retry, "force_merge": { "max_num_segments": 1 } },
              { "retry": retry, "index_priority": { "priority": 50 } }
            ],
            "transitions": [ { "state_name": "cold", "conditions": { "min_index_age": $cold } } ]
          },
          {
            "name": "cold",
            "actions": [
              { "retry": retry, "replica_count": { "number_of_replicas": 0 } },
              { "retry": retry, "allocation": { "require": { "temp": "cold" }, "wait_for": true } },
              { "retry": retry, "index_priority": { "priority": 0 } }
            ],
            "transitions": []
          }
        ],
        "ism_template": [ { "index_patterns": [ $pattern, $events ], "priority": 100 } ]
      }
    }' > "${body}"

    local url="${SOS_URL}/_plugins/_ism/policies/${SOS_ISM_POLICY_ID}"
    sos_request GET "${url}" || sos_die "Transport failure reading ISM policy"
    case "${SOS_STATUS}" in
        200)
            local seq term
            seq="$(jq -r '._seq_no' <<<"${SOS_BODY}")"
            term="$(jq -r '._primary_term' <<<"${SOS_BODY}")"
            sos_call PUT "${url}?if_seq_no=${seq}&if_primary_term=${term}" "${body}"
            sos_ok "ISM policy '${SOS_ISM_POLICY_ID}' updated (applies to newly managed indices)."
            ;;
        404)
            sos_call PUT "${url}" "${body}"
            sos_ok "ISM policy '${SOS_ISM_POLICY_ID}' created (hot ${SOS_HOT_AGE} -> warm -> cold @ ${SOS_COLD_AGE})."
            ;;
        *)
            sos_die "Unexpected HTTP ${SOS_STATUS} reading ISM policy: $(sos_trunc "${SOS_BODY}")"
            ;;
    esac
}

sos_dc_push_index_template() {
    local body="${SOS_TMP}/index_template.json"
    jq -n \
        --arg pattern "${SOS_INDEX_PATTERN}" \
        --arg policy "${SOS_ISM_POLICY_ID}" \
        --argjson hot_replicas "${SOS_HOT_REPLICAS}" '
    {
      "index_patterns": [ $pattern ],
      "priority": 200,
      "template": {
        "settings": {
          "index.number_of_shards": 1,
          "index.number_of_replicas": $hot_replicas,
          "index.refresh_interval": "5s",
          "index.codec": "best_compression",
          "index.routing.allocation.require.temp": "hot",
          "index.mapping.total_fields.limit": 10000,
          "index.soft_deletes.enabled": true,
          "index.soft_deletes.retention_lease.period": "12h"
        },
        "mappings": {
          "date_detection": false,
          "dynamic_templates": [
            { "ip_fields": { "match": "ip", "mapping": { "type": "ip", "ignore_malformed": true } } },
            { "strings_as_keyword": {
                "match_mapping_type": "string",
                "mapping": { "type": "keyword", "ignore_above": 1024 } } }
          ],
          "properties": {
            "@timestamp":  { "type": "date", "format": "yyyy-MM-dd'\''T'\''HH:mm:ss.SSSZ||strict_date_optional_time||epoch_millis" },
            "timestamp":   { "type": "date", "format": "yyyy-MM-dd'\''T'\''HH:mm:ss.SSSZ||strict_date_optional_time||epoch_millis" },
            "event_time":  { "type": "date", "format": "yyyy-MM-dd'\''T'\''HH:mm:ss.SSSZ||strict_date_optional_time||epoch_millis", "ignore_malformed": true },
            "ingest_time": { "type": "date" },
            "id":          { "type": "keyword" },
            "kind":        { "type": "keyword" },
            "site":        { "type": "keyword" },
            "status":      { "type": "keyword" },
            "full_log":    { "type": "text" },
            "defsiem_site": { "type": "keyword" },
            "rule": { "properties": {
                "id":          { "type": "keyword" },
                "name":        { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 512 } } },
                "description": { "type": "text" },
                "summary":     { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 512 } } },
                "level":       { "type": "integer" },
                "severity":    { "type": "keyword" },
                "kind":        { "type": "keyword" },
                "groups":      { "type": "keyword" },
                "mitre": { "properties": { "tactics": { "type": "keyword" }, "techniques": { "type": "keyword" } } } } },
            "agent":       { "properties": { "id": { "type": "keyword" }, "name": { "type": "keyword" } } },
            "source":      { "properties": { "port": { "type": "integer" } } },
            "destination": { "properties": { "port": { "type": "integer" } } },
            "user":        { "properties": { "name": { "type": "keyword" } } },
            "correlation": { "properties": { "type": { "type": "keyword" }, "group": { "type": "keyword" },
                                             "count": { "type": "integer" }, "span_seconds": { "type": "float" } } },
            "data":        { "type": "object", "dynamic": true }
          }
        }
      },
      "_meta": { "managed_by": "defsiem setup_opensearch.sh", "ism_policy": $policy }
    }' > "${body}"

    sos_call PUT "${SOS_URL}/_index_template/${SOS_TEMPLATE_NAME}" "${body}"
    sos_ok "Index template '${SOS_TEMPLATE_NAME}' applied to '${SOS_INDEX_PATTERN}' (hot tier, replicas=${SOS_HOT_REPLICAS})."
}

sos_dc_push_events_template() {
    local body="${SOS_TMP}/events_template.json"
    jq -n --arg pattern "${SOS_EVENTS_PATTERN}" --argjson hot_replicas "${SOS_HOT_REPLICAS}" '
    {
      "index_patterns": [ $pattern ],
      "priority": 200,
      "template": {
        "settings": {
          "index.number_of_shards": 1,
          "index.number_of_replicas": $hot_replicas,
          "index.refresh_interval": "10s",
          "index.codec": "best_compression",
          "index.routing.allocation.require.temp": "hot",
          "index.mapping.total_fields.limit": 5000,
          "index.soft_deletes.enabled": true,
          "index.soft_deletes.retention_lease.period": "12h"
        },
        "mappings": {
          "date_detection": false,
          "dynamic_templates": [
            { "ip_fields": { "match": "ip", "mapping": { "type": "ip", "ignore_malformed": true } } },
            { "strings_as_keyword": { "match_mapping_type": "string",
                                      "mapping": { "type": "keyword", "ignore_above": 1024 } } }
          ],
          "properties": {
            "@timestamp":  { "type": "date", "format": "yyyy-MM-dd'\''T'\''HH:mm:ss.SSSZ||strict_date_optional_time||epoch_millis", "ignore_malformed": true },
            "ingest_time": { "type": "date" },
            "message":     { "type": "text" },
            "event": { "properties": { "original": { "type": "text" }, "module": { "type": "keyword" },
                                       "action": { "type": "keyword" }, "outcome": { "type": "keyword" } } }
          }
        }
      },
      "_meta": { "managed_by": "defsiem setup_opensearch.sh" }
    }' > "${body}"
    sos_call PUT "${SOS_URL}/_index_template/${SOS_EVENTS_TEMPLATE_NAME}" "${body}"
    sos_ok "Index template '${SOS_EVENTS_TEMPLATE_NAME}' applied to '${SOS_EVENTS_PATTERN}'."
}

# Least-privilege writer for the Fluent Bit sidecar (no admin creds in pods).
sos_dc_push_ingest_identity() {
    if [[ -z "${DEFSIEM_INGEST_PASSWORD:-}" ]]; then
        sos_warn "DEFSIEM_INGEST_PASSWORD not exported: skipping ingest user '${SOS_INGEST_USER}'."
        return 0
    fi
    local role="defsiem_alerts_writer" f
    f="${SOS_TMP}/role.json"
    jq -n --arg pattern "${SOS_INDEX_PATTERN}" --arg events "${SOS_EVENTS_PATTERN}" '{
      "description": "DefSIEM Fluent Bit sidecar: append-only writer for alert and event indices",
      "cluster_permissions": [ "cluster_monitor", "cluster_composite_ops", "indices:data/write/bulk" ],
      "index_permissions": [ {
        "index_patterns": [ $pattern, $events ],
        "allowed_actions": [ "create_index", "write", "indices:admin/mapping/put", "indices:data/write/bulk*" ]
      } ]
    }' > "${f}"
    sos_call PUT "${SOS_URL}/_plugins/_security/api/roles/${role}" "${f}"

    f="${SOS_TMP}/user.json"
    jq -n --arg pw "${DEFSIEM_INGEST_PASSWORD}" \
        '{ "password": $pw, "backend_roles": [], "description": "DefSIEM Fluent Bit sidecar ingest identity" }' > "${f}"
    sos_call PUT "${SOS_URL}/_plugins/_security/api/internalusers/${SOS_INGEST_USER}" "${f}"
    rm -f "${f}"

    f="${SOS_TMP}/mapping.json"
    jq -n --arg u "${SOS_INGEST_USER}" '{ "users": [ $u ], "backend_roles": [], "hosts": [] }' > "${f}"
    sos_call PUT "${SOS_URL}/_plugins/_security/api/rolesmapping/${role}" "${f}"
    sos_ok "Ingest identity '${SOS_INGEST_USER}' mapped to role '${role}'."
}

sos_dc_build_saved_objects() {
    local out="$1"
    jq -n \
        --arg ip_id "${SOS_INDEX_PATTERN_ID}" \
        --arg events "${SOS_EVENTS_PATTERN}" \
        --arg pattern "${SOS_INDEX_PATTERN}" '
    def ip_ref: [ { "name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": $ip_id } ];
    def vis_search: { "query": { "query": "", "language": "kuery" }, "filter": [],
                      "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index" } | tojson;
    def count_agg: { "id": "1", "enabled": true, "type": "count", "schema": "metric", "params": {} };
    def terms_agg($id; $schema; $field; $size): {
      "id": $id, "enabled": true, "type": "terms", "schema": $schema,
      "params": { "field": $field, "orderBy": "1", "order": "desc", "size": $size,
                  "otherBucket": false, "otherBucketLabel": "Other",
                  "missingBucket": false, "missingBucketLabel": "Missing" } };
    def vis($id; $title; $desc; $state): {
      "type": "visualization", "id": $id,
      "attributes": {
        "title": $title, "description": $desc, "version": 1,
        "visState": ($state + { "title": $title } | tojson),
        "uiStateJSON": "{}",
        "kibanaSavedObjectMeta": { "searchSourceJSON": vis_search }
      },
      "references": ip_ref };

    [
      {
        "type": "index-pattern", "id": $ip_id,
        "attributes": { "title": $pattern, "timeFieldName": "@timestamp" }
      },

      vis("defsiem-alerts-over-time"; "DefSIEM - Alerts Over Time";
          "Alert volume per interval, stacked by rule level";
      {
        "type": "histogram",
        "aggs": [
          count_agg,
          { "id": "2", "enabled": true, "type": "date_histogram", "schema": "segment",
            "params": { "field": "@timestamp", "useNormalizedOpenSearchInterval": true,
                        "scaleMetricValues": false, "interval": "auto", "drop_partials": false,
                        "min_doc_count": 1, "extended_bounds": {} } },
          terms_agg("3"; "group"; "rule.level"; 16)
        ],
        "params": {
          "type": "histogram", "grid": { "categoryLines": false },
          "categoryAxes": [ { "id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": true,
                              "style": {}, "scale": { "type": "linear" },
                              "labels": { "show": true, "filter": true, "truncate": 100 }, "title": {} } ],
          "valueAxes": [ { "id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": true,
                           "style": {}, "scale": { "type": "linear", "mode": "normal" },
                           "labels": { "show": true, "rotate": 0, "filter": false, "truncate": 100 },
                           "title": { "text": "Alerts" } } ],
          "seriesParams": [ { "show": true, "type": "histogram", "mode": "stacked",
                              "data": { "label": "Alerts", "id": "1" }, "valueAxis": "ValueAxis-1",
                              "drawLinesBetweenPoints": true, "lineWidth": 2, "showCircles": true } ],
          "addTooltip": true, "addLegend": true, "legendPosition": "right",
          "times": [], "addTimeMarker": false, "labels": { "show": false },
          "thresholdLine": { "show": false, "value": 10, "width": 1, "style": "full", "color": "#E7664C" }
        }
      }),

      vis("defsiem-rule-levels"; "DefSIEM - Alerts by Rule Level";
          "Share of alerts per rule severity level";
      {
        "type": "pie",
        "aggs": [ count_agg, terms_agg("2"; "segment"; "rule.level"; 16) ],
        "params": { "type": "pie", "addTooltip": true, "addLegend": true, "legendPosition": "right",
                    "isDonut": true,
                    "labels": { "show": true, "values": true, "last_level": true, "truncate": 100 } }
      }),

      vis("defsiem-top-rules"; "DefSIEM - Top Triggered Rules";
          "Most frequent detection rules (id and name)";
      {
        "type": "table",
        "aggs": [ count_agg,
                  terms_agg("2"; "bucket"; "rule.id"; 10),
                  terms_agg("3"; "bucket"; "rule.name.keyword"; 1) ],
        "params": { "perPage": 10, "showPartialRows": false, "showMetricsAtAllLevels": false,
                    "showTotal": false, "totalFunc": "sum", "percentageCol": "" }
      }),

      vis("defsiem-mitre-techniques"; "DefSIEM - MITRE ATT&CK Techniques";
          "Alerts per ATT&CK technique";
      {
        "type": "horizontal_bar",
        "aggs": [ count_agg, terms_agg("2"; "segment"; "rule.mitre.techniques"; 15) ],
        "params": { "type": "histogram", "addTooltip": true, "addLegend": false }
      }),

      {
        "type": "index-pattern", "id": "defsiem-events",
        "attributes": { "title": $events, "timeFieldName": "@timestamp" }
      },

      {
        "type": "dashboard", "id": "defsiem-overview",
        "attributes": {
          "title": "DefSIEM Overview",
          "description": "DefSIEM alert ingestion overview (provisioned by setup_opensearch.sh)",
          "version": 1,
          "timeRestore": true, "timeFrom": "now-24h", "timeTo": "now",
          "refreshInterval": { "pause": false, "value": 30000 },
          "optionsJSON": ({ "hidePanelTitles": false, "useMargins": true } | tojson),
          "panelsJSON": ([
              { "version": "2.19.1", "panelIndex": "1", "embeddableConfig": {}, "panelRefName": "panel_0",
                "gridData": { "x": 0,  "y": 0,  "w": 48, "h": 15, "i": "1" } },
              { "version": "2.19.1", "panelIndex": "2", "embeddableConfig": {}, "panelRefName": "panel_1",
                "gridData": { "x": 0,  "y": 15, "w": 20, "h": 15, "i": "2" } },
              { "version": "2.19.1", "panelIndex": "3", "embeddableConfig": {}, "panelRefName": "panel_2",
                "gridData": { "x": 20, "y": 15, "w": 28, "h": 15, "i": "3" } },
              { "version": "2.19.1", "panelIndex": "4", "embeddableConfig": {}, "panelRefName": "panel_3",
                "gridData": { "x": 0, "y": 30, "w": 48, "h": 15, "i": "4" } }
            ] | tojson),
          "kibanaSavedObjectMeta": {
            "searchSourceJSON": ({ "query": { "query": "", "language": "kuery" }, "filter": [] } | tojson)
          }
        },
        "references": [
          { "name": "panel_0", "type": "visualization", "id": "defsiem-alerts-over-time" },
          { "name": "panel_1", "type": "visualization", "id": "defsiem-rule-levels" },
          { "name": "panel_2", "type": "visualization", "id": "defsiem-top-rules" },
          { "name": "panel_3", "type": "visualization", "id": "defsiem-mitre-techniques" }
        ]
      }
    ]' > "${out}"
}

sos_dc_push_dashboards() {
    local -a osd_headers=("osd-xsrf: true" "securitytenant: global")
    local objects="${SOS_TMP}/saved_objects.json" settings="${SOS_TMP}/osd_settings.json" failed

    sos_wait_for_dashboards
    sos_dc_build_saved_objects "${objects}"

    sos_call POST "${SOS_DASHBOARDS_URL}/api/saved_objects/_bulk_create?overwrite=true" "${objects}" "${osd_headers[@]}"
    failed="$(jq '[.saved_objects[] | select(.error != null)] | length' <<<"${SOS_BODY}")"
    if [[ "${failed}" != "0" ]]; then
        sos_die "Saved-object import reported ${failed} error(s): $(jq -c '[.saved_objects[] | select(.error != null) | {id, error}]' <<<"${SOS_BODY}")"
    fi
    sos_ok "Imported index patterns '${SOS_INDEX_PATTERN}' + '${SOS_EVENTS_PATTERN}', 4 visualizations and dashboard 'DefSIEM Overview'."

    jq -n --arg id "${SOS_INDEX_PATTERN_ID}" '{ "changes": { "defaultIndex": $id } }' > "${settings}"
    sos_call POST "${SOS_DASHBOARDS_URL}/api/opensearch-dashboards/settings" "${settings}" "${osd_headers[@]}"
    sos_ok "Default index pattern set to '${SOS_INDEX_PATTERN_ID}'."

    sos_call GET "${SOS_DASHBOARDS_URL}/api/saved_objects/dashboard/defsiem-overview" "" "${osd_headers[@]}"
    sos_ok "Verified dashboard 'defsiem-overview' is retrievable."
}

sos_role_dc() {
    sos_info "Configuring PRIMARY site (DC) at ${SOS_URL}"
    sos_wait_for_cluster
    sos_dc_push_ism_policy
    sos_dc_push_index_template
    sos_dc_push_events_template
    sos_dc_push_ingest_identity
    if [[ -n "${SOS_DASHBOARDS_URL}" ]]; then
        sos_dc_push_dashboards
    else
        sos_warn "No --dashboards-url given: skipping Dashboards saved objects."
    fi
    sos_ok "DC site configuration complete."
}

# =============================================================================
# DR ROLE
# =============================================================================
sos_dr_configure_remote() {
    local body="${SOS_TMP}/remote.json" a="${SOS_LEADER_ALIAS}"
    jq -n --arg a "${a}" --arg seeds "${SOS_LEADER_SEEDS}" '
      { "persistent": {
          ("cluster.remote." + $a + ".mode"):                     "sniff",
          ("cluster.remote." + $a + ".seeds"):                    ($seeds | split(",") | map(select(length > 0))),
          ("cluster.remote." + $a + ".transport.compress"):       true,
          ("cluster.remote." + $a + ".transport.ping_schedule"):  "30s",
          ("cluster.remote." + $a + ".skip_unavailable"):         true
      } }' > "${body}"
    sos_call PUT "${SOS_URL}/_cluster/settings" "${body}"
    sos_ok "Remote cluster '${a}' registered (sniff, compressed transport) -> ${SOS_LEADER_SEEDS}"
}

# WAN protection: throttle bulk recovery and shrink CCR transfer units so a
# bootstrap or catch-up cannot saturate the DC<->DR link.
sos_dr_configure_bandwidth() {
    local body="${SOS_TMP}/ccr_tuning.json"
    jq -n \
        --arg rate "${SOS_MAX_BYTES_PER_SEC}" \
        --arg chunk "${SOS_CHUNK_SIZE}" \
        --argjson files "${SOS_MAX_FILE_CHUNKS}" \
        --argjson ops "${SOS_OPS_BATCH_SIZE}" \
        --argjson readers "${SOS_READERS_PER_SHARD}" '
      { "persistent": {
          "indices.recovery.max_bytes_per_sec":                                  $rate,
          "plugins.replication.follower.index.recovery.chunk_size":              $chunk,
          "plugins.replication.follower.index.recovery.max_concurrent_file_chunks": $files,
          "plugins.replication.follower.index.ops_batch_size":                   $ops,
          "plugins.replication.follower.concurrent_readers_per_shard":           $readers
      } }' > "${body}"
    sos_call PUT "${SOS_URL}/_cluster/settings" "${body}"
    sos_ok "CCR bandwidth guardrails: max_bytes_per_sec=${SOS_MAX_BYTES_PER_SEC}, chunk=${SOS_CHUNK_SIZE}, file_chunks=${SOS_MAX_FILE_CHUNKS}, ops_batch=${SOS_OPS_BATCH_SIZE}, readers/shard=${SOS_READERS_PER_SHARD}"
}

sos_dr_wait_remote_connected() {
    local deadline=$(( SECONDS + SOS_TIMEOUT )) connected
    sos_info "Waiting for mTLS transport link to '${SOS_LEADER_ALIAS}'..."
    while (( SECONDS < deadline )); do
        if sos_request GET "${SOS_URL}/_remote/info" && [[ "${SOS_STATUS}" == "200" ]]; then
            connected="$(jq -r --arg a "${SOS_LEADER_ALIAS}" '.[$a].connected // false' <<<"${SOS_BODY}")"
            if [[ "${connected}" == "true" ]]; then
                sos_ok "Remote '${SOS_LEADER_ALIAS}' connected ($(jq -r --arg a "${SOS_LEADER_ALIAS}" '.[$a].num_nodes_connected' <<<"${SOS_BODY}") node connections)."
                return 0
            fi
        fi
        sleep 5
    done
    sos_die "Remote '${SOS_LEADER_ALIAS}' never connected: $(sos_trunc "${SOS_BODY}"). Check nodes_dn / shared CA / NetworkPolicy on 9300."
}

sos_dr_start_autofollow() {
    local body="${SOS_TMP}/autofollow.json" existing name pattern pair
    for pair in "${SOS_AUTOFOLLOW_NAME}|${SOS_INDEX_PATTERN}" "${SOS_EVENTS_AUTOFOLLOW_NAME}|${SOS_EVENTS_PATTERN}"; do
        name="${pair%%|*}"
        pattern="${pair#*|}"
        sos_call GET "${SOS_URL}/_plugins/_replication/autofollow_stats"
        existing="$(jq -r --arg n "${name}" '[.autofollow_stats[]? | select(.name == $n)] | length' <<<"${SOS_BODY}")"
        if [[ "${existing}" != "0" ]]; then
            sos_ok "Auto-follow rule '${name}' already active; leaving it untouched."
            continue
        fi
        jq -n \
            --arg alias "${SOS_LEADER_ALIAS}" \
            --arg name "${name}" \
            --arg pattern "${pattern}" \
            --arg role "${SOS_CCR_ROLE}" '
          { "leader_alias": $alias, "name": $name, "pattern": $pattern,
            "use_roles": { "leader_cluster_role": $role, "follower_cluster_role": $role } }' > "${body}"
        sos_call POST "${SOS_URL}/_plugins/_replication/_autofollow" "${body}"
        sos_ok "Auto-follow rule '${name}' created: ${SOS_LEADER_ALIAS}:${pattern} -> DR"
    done
}

sos_role_dr() {
    sos_info "Configuring DISASTER RECOVERY site (DR) at ${SOS_URL}"
    sos_wait_for_cluster
    sos_dr_configure_remote
    sos_dr_configure_bandwidth
    sos_dr_wait_remote_connected
    sos_dr_start_autofollow
    sos_ok "DR site configuration complete."
}


# =============================================================================
# STATUS ROLE (read-only; exit 2 when degraded so it can back a cron/probe)
# =============================================================================
sos_role_status() {
    local degraded=0 health idx status
    sos_call GET "${SOS_URL}/_cluster/health"
    health="$(jq -r '.status' <<<"${SOS_BODY}")"
    sos_info "cluster=$(jq -r '.cluster_name' <<<"${SOS_BODY}") status=${health} nodes=$(jq -r '.number_of_nodes' <<<"${SOS_BODY}") unassigned_shards=$(jq -r '.unassigned_shards' <<<"${SOS_BODY}")"
    [[ "${health}" == "green" ]] || degraded=1

    sos_call GET "${SOS_URL}/_cat/nodeattrs?format=json&h=node,attr,value"
    sos_info "tiers: $(jq -r '[.[] | select(.attr == "temp") | "\(.node)=\(.value)"] | join(" ")' <<<"${SOS_BODY}")"

    sos_call GET "${SOS_URL}/_remote/info"
    if [[ "$(jq 'length' <<<"${SOS_BODY}")" != "0" ]]; then
        while IFS=$'\t' read -r alias connected nodes; do
            sos_info "remote=${alias} connected=${connected} node_connections=${nodes}"
            [[ "${connected}" == "true" ]] || degraded=1
        done < <(jq -r 'to_entries[] | [.key, (.value.connected|tostring), (.value.num_nodes_connected|tostring)] | @tsv' <<<"${SOS_BODY}")

        if sos_request GET "${SOS_URL}/_plugins/_replication/follower_stats" && [[ "${SOS_STATUS}" == "200" ]]; then
            for idx in $(jq -r '.index_stats // {} | keys[]' <<<"${SOS_BODY}"); do
                sos_request GET "${SOS_URL}/_plugins/_replication/${idx}/_status" || true
                status="$(jq -r '.status // "UNKNOWN"' <<<"${SOS_BODY}" 2>/dev/null || echo UNKNOWN)"
                sos_info "follower=${idx} replication=${status}"
                [[ "${status}" == "SYNCING" || "${status}" == "BOOTSTRAPPING" ]] || degraded=1
            done
        fi
    fi

    if sos_request GET "${SOS_URL}/_plugins/_ism/explain/${SOS_INDEX_PATTERN}" && [[ "${SOS_STATUS}" == "200" ]]; then
        while IFS=$'\t' read -r idx policy state failed; do
            sos_info "ism index=${idx} policy=${policy} state=${state} failed=${failed}"
            [[ "${failed}" == "true" ]] && degraded=1
        done < <(jq -r 'to_entries[] | select(.value | type == "object") |
                        [.key, (.value["index.plugins.index_state_management.policy_id"] // .value.policy_id // "none"),
                         (.value.state.name // "pending"), ((.value.info.failed // false)|tostring)] | @tsv' <<<"${SOS_BODY}")
    fi

    if (( degraded )); then
        sos_warn "Site at ${SOS_URL} is DEGRADED."
        exit 2
    fi
    sos_ok "Site at ${SOS_URL} is healthy."
}

# =============================================================================
# DR-PROMOTE ROLE (failover). Irreversible by design: OpenSearch CCR cannot
# resume a follower after _stop. Re-seed the old DC from DR before failback.
# =============================================================================
sos_role_dr_promote() {
    local body="${SOS_TMP}/promote.json" idx promoted=0
    sos_warn "PROMOTING DR at ${SOS_URL}: replication from '${SOS_LEADER_ALIAS}' will be stopped permanently."
    sos_wait_for_cluster

    # 1. Stop auto-follow first so no new followers appear mid-promotion.
    local rule
    for rule in "${SOS_AUTOFOLLOW_NAME}" "${SOS_EVENTS_AUTOFOLLOW_NAME}"; do
        jq -n --arg a "${SOS_LEADER_ALIAS}" --arg n "${rule}" '{ "leader_alias": $a, "name": $n }' > "${body}"
        sos_request DELETE "${SOS_URL}/_plugins/_replication/_autofollow" "${body}" || sos_die "Transport failure deleting auto-follow rule"
        case "${SOS_STATUS}" in
            2??) sos_ok "Auto-follow rule '${rule}' removed." ;;
            404) sos_warn "Auto-follow rule '${rule}' not present." ;;
            *)   sos_die "Could not remove auto-follow rule '${rule}' (HTTP ${SOS_STATUS}): $(sos_trunc "${SOS_BODY}")" ;;
        esac
    done

    # 2. Stop every follower index -> becomes a regular, writable index.
    sos_call GET "${SOS_URL}/_plugins/_replication/follower_stats"
    printf '{}' > "${body}"
    for idx in $(jq -r '.index_stats // {} | keys[]' <<<"${SOS_BODY}"); do
        sos_request POST "${SOS_URL}/_plugins/_replication/${idx}/_stop" "${body}" || sos_die "Transport failure stopping ${idx}"
        if [[ "${SOS_STATUS}" =~ ^2 ]]; then
            sos_ok "Promoted '${idx}' to writable."
            promoted=$(( promoted + 1 ))
        else
            sos_die "Failed to stop replication on '${idx}' (HTTP ${SOS_STATUS}): $(sos_trunc "${SOS_BODY}")"
        fi
    done

    # 3. Drop the remote link so the old leader cannot be written to by mistake.
    jq -n --arg a "${SOS_LEADER_ALIAS}" '{ "persistent": {
        ("cluster.remote." + $a + ".seeds"): null,
        ("cluster.remote." + $a + ".mode"): null,
        ("cluster.remote." + $a + ".transport.compress"): null,
        ("cluster.remote." + $a + ".transport.ping_schedule"): null,
        ("cluster.remote." + $a + ".skip_unavailable"): null } }' > "${body}"
    sos_call PUT "${SOS_URL}/_cluster/settings" "${body}"

    sos_ok "DR promotion complete: ${promoted} index(es) writable. Next: run '--role dc' against this site, then repoint Fluent Bit (OPENSEARCH_HOST) to DR."
}

# =============================================================================
sos_main() {
    sos_defaults
    sos_parse_args "$@"
    sos_validate
    sos_require_tools
    sos_init_http
    trap 'rm -rf "${SOS_TMP:-/nonexistent}"' EXIT
    case "${SOS_ROLE}" in
        dc) sos_role_dc ;;
        dr) sos_role_dr ;;
        status) sos_role_status ;;
        dr-promote) sos_role_dr_promote ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    sos_main "$@"
fi
