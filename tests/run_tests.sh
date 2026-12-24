#!/usr/bin/env bash
# ok()/bad() always return 0, so `cond && ok || bad` is a safe if/else here.
# shellcheck disable=SC2015
# =============================================================================
# tests/run_tests.sh - Fast, hermetic test suite (no cluster, no root, ~10s).
# Needs: bash, openssl, jq, python3 (+PyYAML). gpg is optional (signing test).
# Usage: tests/run_tests.sh            exit 0 = all tests passed
# =============================================================================
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

PASS=0
FAIL=0
SKIP=0
ok()   { PASS=$(( PASS + 1 )); printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { FAIL=$(( FAIL + 1 )); printf '  \033[31mFAIL\033[0m %s\n' "$1"; }
skip() { SKIP=$(( SKIP + 1 )); printf '  \033[33mskip\033[0m %s\n' "$1"; }

# expect_exit <code> <description> <cmd...>   (captures output into ${WORK}/out)
expect_exit() {
    local want="$1" desc="$2" got=0
    shift 2
    "$@" >"${WORK}/out" 2>&1 || got=$?
    if [[ "${got}" == "${want}" ]]; then ok "${desc}"; else bad "${desc} (exit ${got}, want ${want}): $(head -c 300 "${WORK}/out")"; fi
}

expect_output() {
    local pattern="$1" desc="$2"
    if grep -Eq -- "${pattern}" "${WORK}/out"; then ok "${desc}"; else bad "${desc}: missing /${pattern}/"; fi
}

# Minimal stand-ins for lib/logging.sh (which tees to an output log on source).
# shellcheck disable=SC2016 # stubs are expanded later, inside the child shell
LOG_STUBS='log_info(){ :; }; log_success(){ :; }; log_warn(){ :; }; log_error(){ echo "E: $1" >&2; exit 1; }
is_step_done(){ return 1; }; mark_step_done(){ :; }'

# -----------------------------------------------------------------------------
echo "[cli] defsiem_build.sh contract"
expect_exit 0  "--version exits 0"            "${REPO}/defsiem_build.sh" --version
expect_output '^[0-9]+\.[0-9]+\.[0-9]+$' "--version prints semver"
[[ "$(cat "${WORK}/out")" == "$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "${REPO}/src/defsiem/__init__.py")" ]] \
    && ok "--version matches the Python package version" || bad "--version differs from package version"
v_py="$(sed -n 's/^version = "\(.*\)"/\1/p' "${REPO}/pyproject.toml")"
v_conf="$(sed -n 's/^VERSION="\(.*\)"/\1/p' "${REPO}/build_settings.conf")"
[[ "${v_py}" == "$(cat "${WORK}/out")" && "${v_conf}" == "${v_py}" ]] \
    && ok "pyproject.toml, __init__.py and build_settings.conf agree on ${v_py}" \
    || bad "version mismatch: pyproject=${v_py} conf=${v_conf} package=$(cat "${WORK}/out")"
expect_exit 0  "--help exits 0"               "${REPO}/defsiem_build.sh" --help
expect_output 'all, test, wheel, offline' "--help lists targets"
expect_exit 64 "invalid --target is rejected" "${REPO}/defsiem_build.sh" --target nope
expect_exit 64 "unknown flag is rejected"     "${REPO}/defsiem_build.sh" --frobnicate

# -----------------------------------------------------------------------------
echo "[cli] setup_opensearch.sh validation"
SOS="${REPO}/lib/setup_opensearch.sh"
CA="${WORK}/dummy-ca.pem"; : > "${CA}"
expect_exit 0 "--help exits 0" bash "${SOS}" --help
expect_exit 1 "missing --role is rejected" env OPENSEARCH_PASSWORD=x bash "${SOS}" --url https://x --cacert "${CA}"
expect_exit 1 "unknown role is rejected" env OPENSEARCH_PASSWORD=x bash "${SOS}" --role prod --url https://x --cacert "${CA}"
expect_exit 1 "plain-http URL is rejected" env OPENSEARCH_PASSWORD=x bash "${SOS}" --role status --url http://x --cacert "${CA}"
expect_exit 1 "password is required from env" env -u OPENSEARCH_PASSWORD bash "${SOS}" --role status --url https://x --cacert "${CA}"
expect_output 'OPENSEARCH_PASSWORD must be exported' "secret-on-argv guidance shown"
expect_exit 1 "bad ISM age is rejected" env OPENSEARCH_PASSWORD=x bash "${SOS}" --role dc --url https://x --cacert "${CA}" --hot-age 6months
expect_exit 1 "dr requires --leader-seeds" env OPENSEARCH_PASSWORD=x bash "${SOS}" --role dr --url https://x --cacert "${CA}"
expect_exit 1 "bad bandwidth unit is rejected" env OPENSEARCH_PASSWORD=x bash "${SOS}" --role dr --url https://x --cacert "${CA}" --leader-seeds a:9300 --max-bytes-per-sec fast
expect_exit 1 "dr-promote refuses without --confirm" env OPENSEARCH_PASSWORD=x bash "${SOS}" --role dr-promote --url https://x --cacert "${CA}"
expect_output 'irreversible' "dr-promote explains why"
expect_exit 1 "option without a value is rejected" env OPENSEARCH_PASSWORD=x bash "${SOS}" --role
expect_output 'requires a value' "missing option value explains why"
expect_exit 1 "control characters in password are rejected" env OPENSEARCH_PASSWORD=$'bad\npw' bash "${SOS}" --role status --url https://x --cacert "${CA}"
expect_output 'must not contain control characters' "newline in password is rejected"

# -----------------------------------------------------------------------------
echo "[pki] shared Root CA + mTLS node certificates"
mkdir -p "${WORK}/pki"
if bash -c "set -euo pipefail; ${LOG_STUBS}; source '${REPO}/lib/qa_tests.sh'; QA_PKI_DIR='${WORK}/pki'; _qa_generate_pki" >"${WORK}/out" 2>&1; then
    ok "PKI generation succeeds"
    P="${WORK}/pki"
    for site in dc dr; do
        subj="$(openssl x509 -in "${P}/node-${site}.pem" -noout -subject -nameopt RFC2253)"
        [[ "${subj}" == "subject=CN=opensearch-${site},OU=Nodes,O=DefSIEM,L=QA,C=US" ]] \
            && ok "node-${site} DN matches nodes_dn allowlist" || bad "node-${site} DN: ${subj}"
        sans="$(openssl x509 -in "${P}/node-${site}.pem" -noout -ext subjectAltName)"
        grep -q "opensearch-${site}-2.opensearch-${site}-headless.defsiem-${site}.svc.cluster.local" <<<"${sans}" \
            && ok "node-${site} SANs cover every pod FQDN" || bad "node-${site} SANs incomplete"
        eku="$(openssl x509 -in "${P}/node-${site}.pem" -noout -ext extendedKeyUsage)"
        [[ "${eku}" == *"Server Authentication"* && "${eku}" == *"Client Authentication"* ]] \
            && ok "node-${site} has serverAuth+clientAuth (mTLS)" || bad "node-${site} EKU: ${eku}"
        [[ "$(head -1 "${P}/node-${site}-key.pem")" == "-----BEGIN PRIVATE KEY-----" ]] \
            && ok "node-${site} key is PKCS#8" || bad "node-${site} key is not PKCS#8"
        openssl verify -CAfile "${P}/ca.pem" "${P}/node-${site}.pem" >/dev/null 2>&1 \
            && ok "node-${site} chains to the shared Root CA" || bad "node-${site} does not chain"
    done
    dsubj="$(openssl x509 -in "${P}/dashboards.pem" -noout -subject -nameopt RFC2253)"
    [[ "${dsubj}" != *"OU=Nodes"* ]] && ok "Dashboards cert cannot impersonate a node" || bad "Dashboards cert has node OU"
    [[ "$(stat -c %a "${P}/ca-key.pem")" == "600" ]] && ok "CA key is mode 0600" || bad "CA key mode $(stat -c %a "${P}/ca-key.pem")"
else
    bad "PKI generation failed: $(head -c 400 "${WORK}/out")"
fi

# -----------------------------------------------------------------------------
echo "[pki] bcrypt normalisation for OpenSearch internal users"
mkdir -p "${WORK}/bin"
cat > "${WORK}/bin/htpasswd" <<'EOF'
#!/usr/bin/env bash
cat >/dev/null
printf 'qa:$2y$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234\r\n'
EOF
chmod +x "${WORK}/bin/htpasswd"
hash="$(PATH="${WORK}/bin:${PATH}" bash -c "set -euo pipefail; ${LOG_STUBS}; source '${REPO}/lib/qa_tests.sh'; _qa_bcrypt secret" 2>&1 || true)"
# shellcheck disable=SC2016 # literal bcrypt prefix
[[ "${hash}" == '$2a$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234' ]] \
    && ok "\$2y\$ -> \$2a\$, user prefix and CRLF stripped" || bad "unexpected hash: ${hash}"

# -----------------------------------------------------------------------------
echo "[supply-chain] checksums, signatures and SLSA v1 provenance"
OUT="${WORK}/output"
mkdir -p "${OUT}/dist" "${OUT}/offline" "${OUT}/images" "${OUT}/sbom"
echo whl > "${OUT}/dist/defsiem-1.0.0-py3-none-any.whl"
echo tgz > "${OUT}/offline/defsiem-1.0.0-el9-x86_64.tar.gz"
echo oci > "${OUT}/images/defsiem-1.0.0-x86_64.oci.tar"
echo '{}' > "${OUT}/sbom/defsiem-1.0.0-el9.spdx.json"
echo ignored > "${OUT}/offline/notes.txt"
SIGN_ENV="${LOG_STUBS}
OUTPUT_DIR_ABS='${OUT}' BASE_DIR='${REPO}' VERSION=1.0.0 TARGET=all SOURCE_DATE_EPOCH=1735000000"
if bash -c "set -euo pipefail; ${SIGN_ENV}; GPG_KEY_ID= SIGN_ARTIFACTS=0; source '${REPO}/lib/signing.sh'; sign_artifacts" >"${WORK}/out" 2>&1; then
    ok "unsigned run produces checksums + provenance"
    (cd "${OUT}" && sha256sum -c --quiet SHA256SUMS) && ok "SHA256SUMS verifies" || bad "SHA256SUMS does not verify"
    [[ "$(wc -l < "${OUT}/SHA256SUMS")" -eq 4 ]] && ok "only shipped artifacts are covered" || bad "unexpected SHA256SUMS: $(cat "${OUT}/SHA256SUMS")"
    jq -e '._type == "https://in-toto.io/Statement/v1" and .predicateType == "https://slsa.dev/provenance/v1"
           and (.subject | length) == 4
           and (.predicate.buildDefinition.resolvedDependencies[0].uri | test("defsiem"))' \
        "${OUT}/provenance/slsa-provenance.json" >/dev/null && ok "provenance is a valid SLSA v1 statement" || bad "provenance malformed"
else
    bad "unsigned signing phase failed: $(head -c 300 "${WORK}/out")"
fi
if command -v gpg >/dev/null 2>&1; then
    export GNUPGHOME="${WORK}/gnupg"
    mkdir -m 700 "${GNUPGHOME}"
    gpg --batch --quiet --passphrase '' --quick-gen-key "DefSIEM CI Test <ci@example.invalid>" ed25519 sign never >/dev/null 2>&1
    KID="$(gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')"
    if bash -c "set -euo pipefail; ${SIGN_ENV}; GPG_KEY_ID='${KID}' SIGN_ARTIFACTS=1; source '${REPO}/lib/signing.sh'; sign_artifacts" >"${WORK}/out" 2>&1; then
        gpg --batch --verify "${OUT}/SHA256SUMS.asc" "${OUT}/SHA256SUMS" 2>/dev/null && ok "SHA256SUMS.asc verifies" || bad "SHA256SUMS.asc invalid"
        gpg --batch --verify "${OUT}/offline/defsiem-1.0.0-el9-x86_64.tar.gz.asc" "${OUT}/offline/defsiem-1.0.0-el9-x86_64.tar.gz" 2>/dev/null \
            && ok "offline installer detached signature verifies" || bad "offline installer signature invalid"
    else
        bad "signed run failed: $(head -c 300 "${WORK}/out")"
    fi
    if bash -c "set -euo pipefail; ${SIGN_ENV}; GPG_KEY_ID= SIGN_ARTIFACTS=1; source '${REPO}/lib/signing.sh'; sign_artifacts" >"${WORK}/out" 2>&1; then
        bad "signing without a key must fail"
    else
        ok "SIGN_ARTIFACTS=1 without DEFSIEM_GPG_KEY_ID fails closed"
    fi
else
    skip "gpg not installed: signature tests"
fi

# -----------------------------------------------------------------------------
echo "[k8s] architecture invariants"
if python3 -I "${REPO}/tests/test_manifests.py" >"${WORK}/out" 2>&1; then
    ok "deploy/k8s satisfies all invariants ($(grep -c '  ok ' "${WORK}/out") checks)"
else
    bad "manifest invariants violated:"; grep FAIL "${WORK}/out" || cat "${WORK}/out"
fi

echo
echo "passed=${PASS} failed=${FAIL} skipped=${SKIP}"
(( FAIL == 0 ))
