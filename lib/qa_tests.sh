#!/usr/bin/env bash
# =============================================================================
# lib/qa_tests.sh - Phase 8: Geo-distributed HA E2E QA (kind on Podman)
# -----------------------------------------------------------------------------
#  Agent --1514/tcp mTLS--> DefSIEM server --alerts.json/events.json--> [emptyDir] --> Fluent Bit sidecar
#        --> DC OpenSearch (3 nodes, NodePort 30920) --CCR over mTLS 9300--> DR (3 nodes)
#
# Sourced by defsiem_build.sh (which already runs `set -Eeuo pipefail` and the
# ERR trap). Can also be sourced standalone together with lib/logging.sh and
# lib/state.sh.
#
# Flow (run_integration_tests):
#   A. kind cluster on Podman           G. DefSIEM server(+Fluent Bit sidecar) + agent
#   B. openssl PKI -> K8s Secrets       H. Inject failed-SSH event on the Agent
#   C. Apply DC/DR manifests            I. Poll DC REST API via NodePort
#   D. Wait for StatefulSets Ready      J. Poll DR REST API (CCR proof)
#   E. setup_opensearch.sh --role dc    K. Destroy cluster (also on failure via EXIT trap)
#   F. setup_opensearch.sh --role dr
#
# Tunables (environment):
#   QA_CLUSTER_NAME      kind cluster name                  (defsiem-qa)
#   QA_KEEP_CLUSTER      1 = keep cluster for debugging     (0)
#   QA_ROLLOUT_TIMEOUT   kubectl rollout timeout            (900s)
#   QA_ALERT_TIMEOUT     seconds to wait for alert on DC    (300)
#   QA_DR_TIMEOUT        seconds to wait for alert on DR    (600)
#   QA_HTPASSWD_IMAGE    image providing htpasswd (bcrypt)  (httpd:2.4-alpine)
# =============================================================================
set -euo pipefail

QA_CLUSTER_NAME="${QA_CLUSTER_NAME:-defsiem-qa}"
QA_KEEP_CLUSTER="${QA_KEEP_CLUSTER:-0}"
QA_ROLLOUT_TIMEOUT="${QA_ROLLOUT_TIMEOUT:-900s}"
QA_ALERT_TIMEOUT="${QA_ALERT_TIMEOUT:-300}"
QA_DR_TIMEOUT="${QA_DR_TIMEOUT:-600}"
QA_HTPASSWD_IMAGE="${QA_HTPASSWD_IMAGE:-docker.io/library/httpd:2.4-alpine}"

QA_DC_API_PORT=30920
QA_DASHBOARDS_PORT=30561
QA_DR_LOCAL_PORT=19200
QA_IMAGE="localhost/defsiem:qa"
QA_CONSOLE_PORT=30443
QA_NS_DC="defsiem-dc"
QA_NS_DR="defsiem-dr"

# Runtime state (initialised in run_integration_tests)
QA_WORK_DIR=""
QA_PKI_DIR=""
QA_SECRETS_DIR=""
QA_KUBECONFIG=""
QA_CURL_CFG=""
QA_ADMIN_PASSWORD=""
QA_PF_PID=""
QA_ALERT_INDEX=""
QA_SUMMARY=()
QA_MARKER=""
QA_AGENT_POD=""
QA_SERVER_POD=""
QA_DEFSIEM_CURL_CFG=""
QA_CLUSTER_CREATED=0

# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
_qa_k8s_dir() { printf '%s/deploy/k8s' "${BASE_DIR:-$(pwd)}"; }

_qa_kubectl() { kubectl --kubeconfig "${QA_KUBECONFIG}" "$@"; }

# curl against OpenSearch with CA pinning; credentials never touch argv.
_qa_curl() {
    curl --silent --show-error --fail --globoff --max-time 20 \
         --cacert "${QA_PKI_DIR}/ca.pem" --config "${QA_CURL_CFG}" "$@"
}

_qa_preflight() {
    local bin missing=()
    for bin in kind kubectl openssl jq curl podman; do
        command -v "${bin}" >/dev/null 2>&1 || missing+=("${bin}")
    done
    ((${#missing[@]} == 0)) || log_error "QA prerequisites missing on host: ${missing[*]}"

    [[ -f "${LIB_DIR:-$(pwd)/lib}/setup_opensearch.sh" ]] || log_error "lib/setup_opensearch.sh not found."
    [[ -d "$(_qa_k8s_dir)" ]] || log_error "deploy/k8s manifests not found at $(_qa_k8s_dir)."

    [[ -f "${BASE_DIR:-$(pwd)}/Containerfile" ]] || log_error "Containerfile not found at the repository root."

    if [[ "$(id -u)" -ne 0 ]]; then
        log_warn "Running rootless: rootless kind-on-podman cannot raise RLIMIT_MEMLOCK, so bootstrap.memory_lock=true will fail. Run the smoke target with sudo."
    fi

    local mmc
    mmc="$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)"
    if (( mmc < 262144 )); then
        log_warn "Host vm.max_map_count=${mmc} (<262144). The privileged init container raises it on the shared kernel; set it persistently on CI runners."
    fi
}

# -----------------------------------------------------------------------------
# Image (built from this repository, side-loaded into kind)
# -----------------------------------------------------------------------------
_qa_build_images() {
    log_info "Building the DefSIEM image from source (${QA_IMAGE})..."
    podman build --pull=missing -f "${BASE_DIR:-$(pwd)}/Containerfile" -t "${QA_IMAGE}" "${BASE_DIR:-$(pwd)}"
    podman save --format docker-archive -o "${QA_WORK_DIR}/defsiem.tar" "${QA_IMAGE}"
    log_success "QA image built: ${QA_IMAGE}"
}

# -----------------------------------------------------------------------------
# A. kind cluster on Podman
# -----------------------------------------------------------------------------
_qa_create_cluster() {
    export KIND_EXPERIMENTAL_PROVIDER=podman
    local existing
    existing="$(kind get clusters 2>/dev/null || true)"
    if grep -qx "${QA_CLUSTER_NAME}" <<<"${existing}"; then
        log_warn "Stale kind cluster '${QA_CLUSTER_NAME}' found; deleting it."
        kind delete cluster --name "${QA_CLUSTER_NAME}"
    fi

    log_info "A. Creating kind cluster '${QA_CLUSTER_NAME}' (provider: podman)..."
    QA_CLUSTER_CREATED=1
    kind create cluster \
        --name "${QA_CLUSTER_NAME}" \
        --config "$(_qa_k8s_dir)/kind-cluster.yaml" \
        --kubeconfig "${QA_KUBECONFIG}" \
        --wait 180s
    _qa_kubectl cluster-info >/dev/null
    log_success "kind cluster '${QA_CLUSTER_NAME}' is up."
}

# -----------------------------------------------------------------------------
# B. PKI: shared Root CA + node/dashboards/admin certs with K8s SANs
# -----------------------------------------------------------------------------
# _qa_issue_cert <name> <subject> <subjectAltName-list>
_qa_issue_cert() {
    local name="$1" subj="$2" sans="$3" d="${QA_PKI_DIR}"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${d}/${name}-key.pem" 2>/dev/null
    openssl req -new -key "${d}/${name}-key.pem" -subj "${subj}" -out "${d}/${name}.csr"
    cat > "${d}/${name}.ext" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
subjectAltName = ${sans}
EOF
    openssl x509 -req -in "${d}/${name}.csr" \
        -CA "${d}/ca.pem" -CAkey "${d}/ca-key.pem" -CAcreateserial \
        -days 825 -sha256 -extfile "${d}/${name}.ext" -out "${d}/${name}.pem" 2>/dev/null
    openssl verify -CAfile "${d}/ca.pem" "${d}/${name}.pem" >/dev/null \
        || log_error "Certificate '${name}' does not chain to the QA Root CA."
    rm -f "${d}/${name}.csr" "${d}/${name}.ext"
    chmod 0600 "${d}/${name}-key.pem"
}

# _qa_site_sans <site> <namespace>: service, headless service, every pod FQDN, wildcard, loopback.
_qa_site_sans() {
    local svc="opensearch-$1" ns="$2" sans i
    sans="DNS:${svc},DNS:${svc}.${ns},DNS:${svc}.${ns}.svc,DNS:${svc}.${ns}.svc.cluster.local"
    sans+=",DNS:${svc}-headless,DNS:${svc}-headless.${ns}.svc,DNS:${svc}-headless.${ns}.svc.cluster.local"
    sans+=",DNS:*.${svc}-headless.${ns}.svc.cluster.local"
    for i in 0 1 2; do
        sans+=",DNS:${svc}-${i},DNS:${svc}-${i}.${svc}-headless.${ns}.svc.cluster.local"
    done
    sans+=",DNS:localhost,IP:127.0.0.1"
    printf '%s' "${sans}"
}

_qa_generate_pki() {
    log_info "B. Generating shared Root CA and mTLS certificates (openssl)..."
    local d="${QA_PKI_DIR}"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "${d}/ca-key.pem" 2>/dev/null
    chmod 0600 "${d}/ca-key.pem"
    openssl req -x509 -new -key "${d}/ca-key.pem" -sha256 -days 1095 \
        -subj "/C=US/L=QA/O=DefSIEM/OU=PKI/CN=DefSIEM QA Root CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" \
        -out "${d}/ca.pem"

    # Node certs: DN matches plugins.security.nodes_dn "CN=opensearch-*,OU=Nodes,O=DefSIEM,L=QA,C=US".
    # Both sites share ONE Root CA, so the DC<->DR transport handshake (CCR) is mutually verified.
    _qa_issue_cert "node-dc" "/C=US/L=QA/O=DefSIEM/OU=Nodes/CN=opensearch-dc" "$(_qa_site_sans dc "${QA_NS_DC}")"
    _qa_issue_cert "node-dr" "/C=US/L=QA/O=DefSIEM/OU=Nodes/CN=opensearch-dr" "$(_qa_site_sans dr "${QA_NS_DR}")"

    # Dashboards server cert: deliberately NOT matching nodes_dn (it must never join the transport layer).
    _qa_issue_cert "dashboards" "/C=US/L=QA/O=DefSIEM/OU=Dashboards/CN=defsiem-dashboards" \
        "DNS:opensearch-dashboards,DNS:opensearch-dashboards.${QA_NS_DC}.svc,DNS:opensearch-dashboards.${QA_NS_DC}.svc.cluster.local,DNS:localhost,IP:127.0.0.1"

    # Admin client cert: matches plugins.security.authcz.admin_dn (break-glass securityadmin.sh).
    _qa_issue_cert "admin" "/C=US/L=QA/O=DefSIEM/OU=Ops/CN=defsiem-admin" "DNS:defsiem-admin"
    log_success "PKI generated (Root CA + node-dc, node-dr, dashboards, admin)."
}

# -----------------------------------------------------------------------------
# Credentials -> K8s Secrets (files only, never literals on argv)
# -----------------------------------------------------------------------------
_qa_bcrypt() {
    local pw="$1" line
    if command -v htpasswd >/dev/null 2>&1; then
        line="$(printf '%s' "${pw}" | htpasswd -inBC 12 qa)"
    else
        line="$(printf '%s' "${pw}" | podman run --rm -i "${QA_HTPASSWD_IMAGE}" htpasswd -inBC 12 qa)"
    fi
    line="${line#qa:}"
    line="${line//$'\r'/}"
    line="${line//$'\n'/}"
    # OpenSearch's BCrypt verifier expects the $2a$/$2b$ prefix; htpasswd emits $2y$.
    # shellcheck disable=SC2016 # literal bcrypt prefixes, not expansions
    if [[ "${line}" == '$2y$'* ]]; then
        line='$2a$'"${line#\$2y\$}"
    fi
    [[ "${line}" =~ ^\$2[ab]\$12\$.{53}$ ]] || log_error "bcrypt hash generation failed."
    printf '%s' "${line}"
}

# _qa_apply_secret <ns> <name> <kubectl create secret generic args...> (idempotent)
_qa_apply_secret() {
    local ns="$1" name="$2"
    shift 2
    _qa_kubectl -n "${ns}" create secret generic "${name}" "$@" --dry-run=client -o yaml \
        | _qa_kubectl apply -f - >/dev/null
}

_qa_create_secrets() {
    log_info "B. Creating credentials and injecting K8s Secrets into ${QA_NS_DC} and ${QA_NS_DR}..."
    local s="${QA_SECRETS_DIR}" p="${QA_PKI_DIR}" admin_hash kibana_hash ns site

    printf '%s' "$(openssl rand -hex 24)" > "${s}/admin-password"
    printf '%s' "$(openssl rand -hex 24)" > "${s}/kibanaserver-password"
    printf '%s' "$(openssl rand -hex 24)" > "${s}/ingest-password"
    printf '%s' "admin" > "${s}/admin-username"
    printf '%s' "defsiem-ingest" > "${s}/ingest-username"
    QA_ADMIN_PASSWORD="$(<"${s}/admin-password")"

    admin_hash="$(_qa_bcrypt "${QA_ADMIN_PASSWORD}")"
    kibana_hash="$(_qa_bcrypt "$(<"${s}/kibanaserver-password")")"
    cat > "${s}/internal_users.yml" <<EOF
---
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "${admin_hash}"
  reserved: true
  backend_roles:
    - "admin"
  description: "DefSIEM QA cluster administrator"

kibanaserver:
  hash: "${kibana_hash}"
  reserved: true
  description: "OpenSearch Dashboards server identity"
EOF

    # curl config for the admin identity (0600, consumed via --config)
    printf 'user = "admin:%s"\n' "${QA_ADMIN_PASSWORD}" > "${QA_CURL_CFG}"
    chmod 0600 "${s}"/*

    for ns in "${QA_NS_DC}" "${QA_NS_DR}"; do
        site="${ns#defsiem-}"
        _qa_apply_secret "${ns}" opensearch-certs \
            --from-file=ca.pem="${p}/ca.pem" \
            --from-file=node.pem="${p}/node-${site}.pem" \
            --from-file=node-key.pem="${p}/node-${site}-key.pem"
        _qa_apply_secret "${ns}" opensearch-ca --from-file=ca.pem="${p}/ca.pem"
        _qa_apply_secret "${ns}" opensearch-admin-cert \
            --from-file=ca.pem="${p}/ca.pem" \
            --from-file=admin.pem="${p}/admin.pem" \
            --from-file=admin-key.pem="${p}/admin-key.pem"
        _qa_apply_secret "${ns}" opensearch-internal-users \
            --from-file=internal_users.yml="${s}/internal_users.yml"
        _qa_apply_secret "${ns}" opensearch-credentials \
            --from-file=admin-username="${s}/admin-username" \
            --from-file=admin-password="${s}/admin-password" \
            --from-file=kibanaserver-password="${s}/kibanaserver-password" \
            --from-file=ingest-username="${s}/ingest-username" \
            --from-file=ingest-password="${s}/ingest-password"
    done
    _qa_apply_secret "${QA_NS_DC}" dashboards-certs \
        --from-file=ca.pem="${p}/ca.pem" \
        --from-file=dashboards.pem="${p}/dashboards.pem" \
        --from-file=dashboards-key.pem="${p}/dashboards-key.pem"
    _qa_create_defsiem_secrets
    log_success "Secrets injected into both namespaces."
}

# DefSIEM's own PKI (agent mTLS + console TLS) is issued by the product itself.
_qa_create_defsiem_secrets() {
    local d="${QA_PKI_DIR}/defsiem" s="${QA_SECRETS_DIR}" san
    mkdir -p "${d}"
    local -a sans=()
    for san in defsiem-server defsiem-server.defsiem-dc defsiem-server.defsiem-dc.svc \
               defsiem-server.defsiem-dc.svc.cluster.local localhost 127.0.0.1; do
        sans+=(--san "${san}")
    done
    podman run --rm --user 0 -v "${d}:/out:Z" "${QA_IMAGE}" pki init --out /out "${sans[@]}" >/dev/null
    # Console admin password must satisfy the product password policy (>=12 chars, 3 classes).
    printf 'Qa-%s-9z' "$(openssl rand -hex 12)" > "${s}/defsiem-admin-password"
    printf '%s' "$(openssl rand -hex 32)" > "${s}/defsiem-enrollment-token"
    chmod 0600 "${s}"/defsiem-* "${d}"/*
    jq -n --rawfile pw "${s}/defsiem-admin-password" '{username: "admin", password: $pw}' > "${s}/defsiem-login.json"
    chmod 0600 "${s}/defsiem-login.json"

    _qa_apply_secret "${QA_NS_DC}" defsiem-pki \
        --from-file=ca.pem="${d}/ca.pem" --from-file=ca-key.pem="${d}/ca-key.pem" \
        --from-file=server.pem="${d}/server.pem" --from-file=server-key.pem="${d}/server-key.pem"
    _qa_apply_secret "${QA_NS_DC}" defsiem-server-secrets \
        --from-file=admin-password="${s}/defsiem-admin-password" \
        --from-file=enrollment-token="${s}/defsiem-enrollment-token"
    _qa_apply_secret "${QA_NS_DC}" defsiem-agent-bootstrap \
        --from-file=token="${s}/defsiem-enrollment-token" --from-file=ca.pem="${d}/ca.pem"
}

# curl against the DefSIEM console API (CA-pinned; bearer token via 0600 config file).
_qa_defsiem_api() {
    local path="$1"
    shift
    curl --silent --show-error --fail --max-time 20 --cacert "${QA_PKI_DIR}/defsiem/ca.pem" \
         --config "${QA_DEFSIEM_CURL_CFG}" "$@" "https://127.0.0.1:${QA_CONSOLE_PORT}${path}"
}

_qa_defsiem_login() {
    local token
    token="$(curl --silent --show-error --fail --max-time 20 --cacert "${QA_PKI_DIR}/defsiem/ca.pem" \
        -H 'Content-Type: application/json' --data-binary "@${QA_SECRETS_DIR}/defsiem-login.json" \
        "https://127.0.0.1:${QA_CONSOLE_PORT}/api/v1/auth/login" | jq -r '.token')" || return 1
    [[ -n "${token}" && "${token}" != "null" ]] || return 1
    QA_DEFSIEM_CURL_CFG="${QA_SECRETS_DIR}/defsiem-curl.cfg"
    printf 'header = "Authorization: Bearer %s"\n' "${token}" > "${QA_DEFSIEM_CURL_CFG}"
    chmod 0600 "${QA_DEFSIEM_CURL_CFG}"
}

# -----------------------------------------------------------------------------
# C/D. Apply manifests and wait for readiness
# -----------------------------------------------------------------------------
_qa_apply_namespaces() {
    _qa_kubectl apply -f "$(_qa_k8s_dir)/00-namespaces.yaml"
}

_qa_apply_opensearch() {
    log_info "C. Applying DC and DR OpenSearch manifests..."
    _qa_kubectl apply -k "$(_qa_k8s_dir)/dc"
    _qa_kubectl apply -k "$(_qa_k8s_dir)/dr"
}

_qa_wait_opensearch() {
    log_info "D. Waiting for StatefulSets to become Ready (timeout ${QA_ROLLOUT_TIMEOUT})..."
    _qa_kubectl -n "${QA_NS_DC}" rollout status statefulset/opensearch-dc --timeout="${QA_ROLLOUT_TIMEOUT}"
    _qa_kubectl -n "${QA_NS_DR}" rollout status statefulset/opensearch-dr --timeout="${QA_ROLLOUT_TIMEOUT}"
    _qa_kubectl -n "${QA_NS_DC}" wait --for=condition=Ready \
        pod/opensearch-dc-0 pod/opensearch-dc-1 pod/opensearch-dc-2 --timeout="${QA_ROLLOUT_TIMEOUT}"
    _qa_kubectl -n "${QA_NS_DR}" wait --for=condition=Ready \
        pod/opensearch-dr-0 pod/opensearch-dr-1 pod/opensearch-dr-2 --timeout="${QA_ROLLOUT_TIMEOUT}"
    _qa_kubectl -n "${QA_NS_DC}" rollout status deployment/opensearch-dashboards --timeout="${QA_ROLLOUT_TIMEOUT}"

    local url="https://127.0.0.1:${QA_DC_API_PORT}" deadline nodes=0 out
    deadline=$((SECONDS + 300))
    while (( SECONDS < deadline )); do
        out="$(_qa_curl "${url}/_cat/nodes?h=name" 2>/dev/null || true)"
        nodes="$(grep -c . <<<"${out}" || true)"
        (( nodes == 3 )) && break
        sleep 5
    done
    (( nodes == 3 )) || log_error "DC REST API via NodePort ${QA_DC_API_PORT} reports ${nodes}/3 nodes."
    log_success "DC (3/3) and DR (3/3) Ready; DC REST API reachable externally on 127.0.0.1:${QA_DC_API_PORT}."
}

# DR has no external edge by design (headless Service only); reach it via port-forward.
_qa_start_dr_port_forward() {
    log_info "Opening port-forward to DR REST API (127.0.0.1:${QA_DR_LOCAL_PORT})..."
    _qa_kubectl -n "${QA_NS_DR}" port-forward --address 127.0.0.1 pod/opensearch-dr-0 \
        "${QA_DR_LOCAL_PORT}:9200" > "${QA_WORK_DIR}/port-forward-dr.log" 2>&1 &
    QA_PF_PID=$!
    local deadline=$((SECONDS + 60))
    while (( SECONDS < deadline )); do
        if _qa_curl "https://127.0.0.1:${QA_DR_LOCAL_PORT}/_cluster/health" >/dev/null 2>&1; then
            log_success "DR REST API reachable through port-forward."
            return 0
        fi
        kill -0 "${QA_PF_PID}" 2>/dev/null || log_error "DR port-forward died: $(cat "${QA_WORK_DIR}/port-forward-dr.log")"
        sleep 2
    done
    log_error "DR REST API not reachable via port-forward within 60s."
}

# -----------------------------------------------------------------------------
# E/F. Site configuration via lib/setup_opensearch.sh
# -----------------------------------------------------------------------------
_qa_configure_sites() {
    local setup="${LIB_DIR:-$(pwd)/lib}/setup_opensearch.sh" seeds="" i
    for i in 0 1 2; do
        seeds+="${seeds:+,}opensearch-dc-${i}.opensearch-dc-headless.${QA_NS_DC}.svc.cluster.local:9300"
    done

    log_info "E. Configuring DC site (ISM, index template, ingest identity, Dashboards objects)..."
    OPENSEARCH_PASSWORD="${QA_ADMIN_PASSWORD}" \
    DEFSIEM_INGEST_PASSWORD="$(<"${QA_SECRETS_DIR}/ingest-password")" \
        bash "${setup}" --role dc \
            --url "https://127.0.0.1:${QA_DC_API_PORT}" \
            --dashboards-url "https://127.0.0.1:${QA_DASHBOARDS_PORT}" \
            --cacert "${QA_PKI_DIR}/ca.pem" \
            --user admin \
            --ingest-user "$(<"${QA_SECRETS_DIR}/ingest-username")" \
            --timeout 600

    log_info "F. Configuring DR site (CCR remote over mTLS 9300, bandwidth limits, auto-follow)..."
    OPENSEARCH_PASSWORD="${QA_ADMIN_PASSWORD}" \
        bash "${setup}" --role dr \
            --url "https://127.0.0.1:${QA_DR_LOCAL_PORT}" \
            --cacert "${QA_PKI_DIR}/ca.pem" \
            --user admin \
            --leader-alias dc-leader \
            --leader-seeds "${seeds}" \
            --max-bytes-per-sec 20mb \
            --chunk-size 4mb \
            --max-file-chunks 2 \
            --timeout 600
    log_success "DC and DR sites configured."
}

# -----------------------------------------------------------------------------
# G. DefSIEM server (+ Fluent Bit sidecar) and agent
# -----------------------------------------------------------------------------
_qa_deploy_defsiem() {
    log_info "G. Loading the DefSIEM image into kind and deploying server (+Fluent Bit sidecar) and agent..."
    kind load image-archive "${QA_WORK_DIR}/defsiem.tar" --name "${QA_CLUSTER_NAME}"

    _qa_kubectl apply -k "$(_qa_k8s_dir)/defsiem"
    _qa_kubectl -n "${QA_NS_DC}" rollout status deployment/defsiem-server --timeout="${QA_ROLLOUT_TIMEOUT}"
    _qa_kubectl -n "${QA_NS_DC}" rollout status deployment/defsiem-agent --timeout="${QA_ROLLOUT_TIMEOUT}"

    QA_SERVER_POD="$(_qa_kubectl -n "${QA_NS_DC}" get pod -l app.kubernetes.io/name=defsiem-server \
        --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')"
    QA_AGENT_POD="$(_qa_kubectl -n "${QA_NS_DC}" get pod -l app.kubernetes.io/name=defsiem-agent \
        --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')"
    [[ -n "${QA_SERVER_POD}" && -n "${QA_AGENT_POD}" ]] || log_error "DefSIEM server/agent pods not found."

    log_info "Waiting for agent '${QA_AGENT_POD}' to enroll and connect over mTLS (1514/TCP)..."
    local deadline out=""
    deadline=$((SECONDS + 300))
    while (( SECONDS < deadline )); do
        if [[ -n "${QA_DEFSIEM_CURL_CFG}" ]] || _qa_defsiem_login 2>/dev/null; then
            out="$(_qa_defsiem_api /api/v1/agents 2>/dev/null || true)"
            if jq -e --arg n "${QA_AGENT_POD}" \
                   '.items[] | select(.name == $n and .status == "active" and .connected == 1)' <<<"${out}" >/dev/null 2>&1; then
                log_success "Agent '${QA_AGENT_POD}' enrolled and online (console API via NodePort ${QA_CONSOLE_PORT})."
                return 0
            fi
        fi
        sleep 5
    done
    log_warn "agents: ${out}"
    log_error "Agent did not come online within 300s."
}

# DefSIEM itself must have raised the alert before we look for it in OpenSearch.
_qa_verify_defsiem_alert() {
    local deadline out=""
    deadline=$((SECONDS + 120))
    while (( SECONDS < deadline )); do
        out="$(_qa_defsiem_api "/api/v1/alerts?q=${QA_MARKER}" 2>/dev/null || true)"
        if jq -e '.total >= 1' <<<"${out}" >/dev/null 2>&1; then
            log_success "DefSIEM raised: $(jq -r '[.items[].rule_id] | unique | join(", ")' <<<"${out}") for marker ${QA_MARKER}."
            QA_SUMMARY+=("DefSIEM alerts for ${QA_MARKER}: $(jq -r '[.items[].rule_id] | unique | join(", ")' <<<"${out}")")
            return 0
        fi
        sleep 3
    done
    log_error "DefSIEM did not raise an alert for ${QA_MARKER}: ${out:0:400}"
}

# -----------------------------------------------------------------------------
# H. Trigger alert: sshd invalid-user failure (DefSIEM rules DS-AUTH-1001 / DS-AUTH-1002)
# -----------------------------------------------------------------------------
_qa_trigger_alert() {
    local line
    line="$(LC_ALL=C date '+%b %e %H:%M:%S') ${QA_AGENT_POD} sshd[$((RANDOM + 1000))]: Failed password for invalid user ${QA_MARKER} from 203.0.113.50 port $((RANDOM % 20000 + 40000)) ssh2"
    # shellcheck disable=SC2016 # $1 is expanded by the remote shell, not here
    _qa_kubectl -n "${QA_NS_DC}" exec "${QA_AGENT_POD}" -c defsiem-agent -- \
        /bin/sh -c 'printf "%s\n" "$1" >> /var/log/secure' _ "${line}"
    log_info "H. Injected failed-SSH event for invalid user '${QA_MARKER}' on agent '${QA_AGENT_POD}'."
}

_qa_marker_query() {
    jq -cn --arg m "${QA_MARKER}" \
        '{ "size": 1, "query": { "match_phrase": { "full_log": $m } },
           "_source": ["rule.id","rule.level","rule.description","agent.name","timestamp"] }'
}

# _qa_search_marker <base-url>: prints the raw search response ("" on error)
_qa_search_marker() {
    _qa_curl -H 'Content-Type: application/json' -X GET \
        "$1/defsiem-alerts-*/_search?ignore_unavailable=true&allow_no_indices=true" \
        --data-binary "$(_qa_marker_query)" 2>/dev/null || true
}

_qa_hits() {
    local n
    n="$(jq -r '.hits.total.value // 0' <<<"$1" 2>/dev/null || true)"
    [[ "${n}" =~ ^[0-9]+$ ]] || n=0
    printf '%s' "${n}"
}

# -----------------------------------------------------------------------------
# I. Primary API verification (DC, external NodePort)
# -----------------------------------------------------------------------------
_qa_verify_dc() {
    local base="https://127.0.0.1:${QA_DC_API_PORT}" deadline next_inject resp hits
    log_info "I. Polling DC REST API (NodePort ${QA_DC_API_PORT}) GET /defsiem-alerts-*/_search ..."
    deadline=$((SECONDS + QA_ALERT_TIMEOUT))
    next_inject=$((SECONDS + 60))
    while (( SECONDS < deadline )); do
        resp="$(_qa_search_marker "${base}")"
        hits="$(_qa_hits "${resp}")"
        if (( hits > 0 )); then
            QA_ALERT_INDEX="$(jq -r '.hits.hits[0]._index' <<<"${resp}")"
            log_success "Alert indexed on DC in '${QA_ALERT_INDEX}': $(jq -c '.hits.hits[0]._source' <<<"${resp}")"
            QA_SUMMARY+=("DC OpenSearch: alert $(jq -r '.hits.hits[0]._source.rule.id' <<<"${resp}") indexed in ${QA_ALERT_INDEX}")
            return 0
        fi
        # Logcollector only reads lines appended after it opened the file; re-inject periodically.
        if (( SECONDS >= next_inject )); then
            _qa_trigger_alert
            next_inject=$((SECONDS + 60))
        fi
        sleep 5
    done
    log_error "Alert '${QA_MARKER}' not indexed on DC within ${QA_ALERT_TIMEOUT}s."
}

_qa_verify_ism_attached() {
    local base="https://127.0.0.1:${QA_DC_API_PORT}" deadline policy=""
    deadline=$((SECONDS + 120))
    while (( SECONDS < deadline )); do
        policy="$(_qa_curl "${base}/_plugins/_ism/explain/${QA_ALERT_INDEX}" 2>/dev/null \
            | jq -r --arg i "${QA_ALERT_INDEX}" \
                '.[$i]["index.plugins.index_state_management.policy_id"] // .[$i].policy_id // empty' 2>/dev/null || true)"
        [[ "${policy}" == "defsiem-alerts-lifecycle" ]] && break
        sleep 5
    done
    [[ "${policy}" == "defsiem-alerts-lifecycle" ]] \
        || log_error "ISM policy 'defsiem-alerts-lifecycle' not attached to ${QA_ALERT_INDEX} (got '${policy}')."
    log_success "ISM hot(180d) -> warm -> cold policy attached to ${QA_ALERT_INDEX}."
    QA_SUMMARY+=("ISM: defsiem-alerts-lifecycle attached to ${QA_ALERT_INDEX}")
}

_qa_verify_dashboards() {
    local base="https://127.0.0.1:${QA_DASHBOARDS_PORT}" id
    for id in "index-pattern/defsiem-alerts" "dashboard/defsiem-overview"; do
        _qa_curl -H 'osd-xsrf: true' "${base}/api/saved_objects/${id}" >/dev/null \
            || log_error "Dashboards saved object '${id}' missing."
    done
    log_success "Dashboards: index pattern 'defsiem-alerts-*' and 'DefSIEM Overview' dashboard present."
    QA_SUMMARY+=("Dashboards: 'DefSIEM Overview' provisioned")
}

# -----------------------------------------------------------------------------
# J. DR API verification (CCR over mTLS)
# -----------------------------------------------------------------------------
_qa_verify_dr() {
    local base="https://127.0.0.1:${QA_DR_LOCAL_PORT}" deadline status="" hits=0
    log_info "J. Polling DR REST API for replicated alert (follower index ${QA_ALERT_INDEX})..."
    deadline=$((SECONDS + QA_DR_TIMEOUT))
    while (( SECONDS < deadline )); do
        status="$(_qa_curl "${base}/_plugins/_replication/${QA_ALERT_INDEX}/_status" 2>/dev/null \
            | jq -r '.status // empty' 2>/dev/null || true)"
        hits="$(_qa_hits "$(_qa_search_marker "${base}")")"
        if [[ "${status}" == "SYNCING" ]] && (( hits > 0 )); then
            log_success "CCR verified: ${QA_ALERT_INDEX} is SYNCING on DR and holds the alert (${hits} hit(s))."
            QA_SUMMARY+=("DR OpenSearch: ${QA_ALERT_INDEX} SYNCING via CCR, ${hits} matching hit(s)")
            return 0
        fi
        sleep 10
    done
    log_error "Alert not replicated to DR within ${QA_DR_TIMEOUT}s (status='${status:-none}', hits=${hits})."
}

# -----------------------------------------------------------------------------
# Diagnostics + teardown
# -----------------------------------------------------------------------------
_qa_collect_diagnostics() {
    [[ -n "${QA_KUBECONFIG}" && -f "${QA_KUBECONFIG}" ]] || return 0
    local dir ns pod c
    dir="${OUTPUT_DIR_ABS:-$(pwd)/output}/qa-k8s-diagnostics/$(date -u +%Y%m%dT%H%M%SZ)"
    mkdir -p "${dir}"
    echo "[WARN] Collecting K8s diagnostics into ${dir} ..." >&2
    for ns in "${QA_NS_DC}" "${QA_NS_DR}"; do
        _qa_kubectl -n "${ns}" get all,pvc,networkpolicy,pdb -o wide > "${dir}/${ns}-resources.txt" 2>&1 || true
        _qa_kubectl -n "${ns}" get events --sort-by=.lastTimestamp > "${dir}/${ns}-events.txt" 2>&1 || true
        while read -r pod; do
            [[ -n "${pod}" ]] || continue
            for c in $(_qa_kubectl -n "${ns}" get pod "${pod}" -o jsonpath='{.spec.containers[*].name}' 2>/dev/null || true); do
                _qa_kubectl -n "${ns}" logs "${pod}" -c "${c}" --tail=500 > "${dir}/${ns}-${pod}-${c}.log" 2>&1 || true
            done
        done < <(_qa_kubectl -n "${ns}" get pods -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)
    done
    [[ -n "${GITHUB_ACTIONS:-}" ]] && _qa_annotate_diagnostics "${dir}"
    return 0
}

# CI: surface the essentials as workflow annotations (job logs need authentication to read).
_qa_annotate_diagnostics() {
    local dir="$1" f body
    _qa_gha() { local title="$1" text="$2"; text="${text//'%'/'%25'}"; echo "::error title=${title}::${text//$'\n'/%0A}"; }
    for f in "${dir}"/*-resources.txt; do
        [[ -f "${f}" ]] && _qa_gha "$(basename "${f}")" "$(grep -E '^(pod|NAME)' "${f}" | head -40)"
    done
    for f in "${dir}"/*-events.txt; do
        [[ -f "${f}" ]] && _qa_gha "$(basename "${f}")" "$(grep -Ev ' Normal ' "${f}" | tail -25)"
    done
    for f in "${dir}"/*.log; do
        [[ -f "${f}" ]] || continue
        body="$(grep -Eai 'error|exception|fatal|fail|denied|refused' "${f}" | tail -15)"
        [[ -n "${body}" ]] || body="$(tail -8 "${f}")"
        _qa_gha "$(basename "${f}")" "${body:0:3500}"
    done
}

_qa_teardown() {
    if [[ -n "${QA_PF_PID}" ]]; then
        kill "${QA_PF_PID}" 2>/dev/null || true
        wait "${QA_PF_PID}" 2>/dev/null || true
        QA_PF_PID=""
    fi
    if (( QA_CLUSTER_CREATED == 1 )); then
        if [[ "${QA_KEEP_CLUSTER}" == "1" ]]; then
            echo "[WARN] QA_KEEP_CLUSTER=1: keeping cluster '${QA_CLUSTER_NAME}' (kubeconfig: ${QA_KUBECONFIG}, secrets: ${QA_SECRETS_DIR})." >&2
        else
            echo "[INFO] K. Destroying kind cluster '${QA_CLUSTER_NAME}'..." >&2
            KIND_EXPERIMENTAL_PROVIDER=podman kind delete cluster --name "${QA_CLUSTER_NAME}" >/dev/null 2>&1 || true
            QA_CLUSTER_CREATED=0
        fi
    fi
    # Never leave generated keys/passwords on disk unless explicitly debugging.
    if [[ "${QA_KEEP_CLUSTER}" != "1" && -n "${QA_WORK_DIR}" && -d "${QA_WORK_DIR}" ]]; then
        rm -rf "${QA_WORK_DIR}"
        QA_WORK_DIR=""
    fi
    return 0
}

_qa_on_exit() {
    local rc=$?
    trap - EXIT
    set +e
    if (( rc != 0 )); then
        _qa_collect_diagnostics
    fi
    _qa_teardown
    exit "${rc}"
}

# -----------------------------------------------------------------------------
# Entry point (called by defsiem_build.sh Phase 8)
# -----------------------------------------------------------------------------
run_integration_tests() {
    if is_step_done "qa_integration"; then return 0; fi
    log_info "Phase 8: Geo-distributed HA E2E QA (kind/Podman, DC+DR OpenSearch, CCR over mTLS)..."

    _qa_preflight

    QA_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/defsiem-qa.XXXXXX")"
    chmod 0700 "${QA_WORK_DIR}"
    QA_PKI_DIR="${QA_WORK_DIR}/pki"
    QA_SECRETS_DIR="${QA_WORK_DIR}/secrets"
    QA_KUBECONFIG="${QA_WORK_DIR}/kubeconfig"
    QA_CURL_CFG="${QA_SECRETS_DIR}/curl-admin.cfg"
    mkdir -p "${QA_PKI_DIR}" "${QA_SECRETS_DIR}"
    chmod 0700 "${QA_PKI_DIR}" "${QA_SECRETS_DIR}"
    QA_MARKER="defsiemqa$(openssl rand -hex 5)"
    QA_ALERT_INDEX=""

    # K is guaranteed: the EXIT trap tears the cluster down on success, failure or Ctrl-C.
    trap _qa_on_exit EXIT

    _qa_build_images
    _qa_create_cluster                 # A
    _qa_generate_pki                   # B
    _qa_apply_namespaces
    _qa_create_secrets                 # B (both namespaces)
    _qa_apply_opensearch               # C
    _qa_wait_opensearch                # D
    _qa_start_dr_port_forward
    _qa_configure_sites                # E + F
    _qa_deploy_defsiem                 # G
    _qa_trigger_alert                  # H
    _qa_verify_defsiem_alert           # H (detected by DefSIEM)
    _qa_verify_dc                      # I
    _qa_verify_ism_attached
    _qa_verify_dashboards
    _qa_verify_dr                      # J

    log_success "E2E QA passed: Agent -(mTLS)-> DefSIEM server -> Fluent Bit -> DC OpenSearch -> CCR(mTLS) -> DR."
    if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
        local IFS=$'\n'
        local text="${QA_SUMMARY[*]}"
        echo "::notice title=K8s geo-HA E2E passed::${text//$'\n'/%0A}"
    fi
    trap - EXIT
    _qa_teardown                       # K
    mark_step_done "qa_integration"
}
