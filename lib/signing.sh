#!/usr/bin/env bash
# =============================================================================
# lib/signing.sh - checksums, detached signatures and SLSA v1 provenance
# -----------------------------------------------------------------------------
# Always produced:
#   output/SHA256SUMS                          every shipped artifact
#   output/provenance/slsa-provenance.json     in-toto Statement v1 / SLSA v1
# With SIGN_ARTIFACTS=1 (key DEFSIEM_GPG_KEY_ID, imported in $GNUPGHOME):
#   <artifact>.asc and output/SHA256SUMS.asc   detached armored signatures
# Offline update bundles (rules/intel) are signed separately with Ed25519 by
# `defsiem bundle create` - see docs/airgap.md.
# =============================================================================

_sign_collect_artifacts() {
    # Shipped artifacts only, NUL-separated, stable order.
    {
        find "${OUTPUT_DIR_ABS}/dist" -maxdepth 1 -type f \( -name '*.whl' -o -name '*.tar.gz' \) -print0 2>/dev/null || true
        find "${OUTPUT_DIR_ABS}/offline" -maxdepth 1 -type f -name '*.tar.gz' -print0 2>/dev/null || true
        find "${OUTPUT_DIR_ABS}/images" -maxdepth 1 -type f -name '*.oci.tar' -print0 2>/dev/null || true
        find "${OUTPUT_DIR_ABS}/windows" -maxdepth 1 -type f -name 'defsiem-agent-*.zip' -print0 2>/dev/null || true
        find "${OUTPUT_DIR_ABS}/sbom" -maxdepth 1 -type f \( -name '*.spdx.json' -o -name '*.grype.json' \) -print0 2>/dev/null || true
    } | sort -z
}

_sign_detached() {
    local file="$1"
    gpg --batch --quiet --no-auto-check-trustdb --yes --local-user "${GPG_KEY_ID}" \
        --armor --detach-sign --output "${file}.asc" "${file}"
    gpg --batch --quiet --verify "${file}.asc" "${file}" >/dev/null 2>&1 \
        || log_error "Detached signature verification failed for $(basename "${file}")"
    log_info "Signed $(basename "${file}")"
}

_sign_builder_id() {
    if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
        printf '%s/%s/.github/workflows/release.yml@%s' "${GITHUB_SERVER_URL}" "${GITHUB_REPOSITORY}" "${GITHUB_REF:-unknown}"
    elif [[ -n "${GITLAB_CI:-}" ]]; then
        printf '%s/-/pipelines/%s' "${CI_PROJECT_URL}" "${CI_PIPELINE_ID}"
    else
        printf 'local://%s/defsiem_build.sh' "$(hostname -f 2>/dev/null || hostname)"
    fi
}

_sign_write_checksums() {
    local sums="${OUTPUT_DIR_ABS}/SHA256SUMS" pkg
    : > "${sums}"
    while IFS= read -r -d '' pkg; do
        ( cd "${OUTPUT_DIR_ABS}" && sha256sum "${pkg#"${OUTPUT_DIR_ABS}"/}" ) >> "${sums}"
    done < <(_sign_collect_artifacts)
    log_info "Wrote $(wc -l < "${sums}") checksums to ${sums}"
}

_sign_write_provenance() {
    local out="${OUTPUT_DIR_ABS}/provenance/slsa-provenance.json" subjects
    command -v jq >/dev/null 2>&1 || log_error "Provenance generation requires jq"
    mkdir -p "${OUTPUT_DIR_ABS}/provenance"
    subjects="$(awk '{ printf "%s\t%s\n", $2, $1 }' "${OUTPUT_DIR_ABS}/SHA256SUMS" \
        | jq -R -s 'split("\n") | map(select(length > 0) | split("\t") | { name: .[0], digest: { sha256: .[1] } })')"
    jq -n \
        --argjson subjects "${subjects}" \
        --arg builder "$(_sign_builder_id)" \
        --arg commit "$(git -C "${BASE_DIR}" rev-parse HEAD 2>/dev/null || echo unknown)" \
        --arg dirty "$(git -C "${BASE_DIR}" status --porcelain 2>/dev/null | head -c1 | wc -c)" \
        --arg version "${VERSION}" --arg target "${TARGET}" --arg epoch "${SOURCE_DATE_EPOCH}" \
        --arg started "${BUILD_STARTED_ON:-}" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --arg signed "${SIGN_ARTIFACTS}" '
      {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": $subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
          "buildDefinition": {
            "buildType": "https://github.com/dramitsinghindia/defsiem/build/v1",
            "externalParameters": { "version": $version, "target": $target },
            "internalParameters": { "SOURCE_DATE_EPOCH": $epoch, "signed": ($signed == "1"),
                                    "dirtyWorkingTree": ($dirty != "0") },
            "resolvedDependencies": [
              { "uri": "git+https://github.com/dramitsinghindia/defsiem", "digest": { "gitCommit": $commit } }
            ]
          },
          "runDetails": {
            "builder": { "id": $builder },
            "metadata": ({ "finishedOn": $finished } + (if $started != "" then { "startedOn": $started } else {} end))
          }
        }
      }' > "${out}"
    log_info "Wrote SLSA v1 provenance for $(jq '.subject | length' "${out}") artifact(s) to ${out}"
}

sign_artifacts() {
    if is_step_done "signing"; then return 0; fi
    log_info "Phase: checksums, signatures and SLSA provenance (SIGN_ARTIFACTS=${SIGN_ARTIFACTS})..."
    local -a artifacts=()
    local pkg
    while IFS= read -r -d '' pkg; do artifacts+=("${pkg}"); done < <(_sign_collect_artifacts)
    (( ${#artifacts[@]} > 0 )) || log_warn "No artifacts found under ${OUTPUT_DIR_ABS}; provenance will be empty."

    if [[ "${SIGN_ARTIFACTS}" -eq 1 ]]; then
        command -v gpg >/dev/null 2>&1 || log_error "SIGN_ARTIFACTS=1 requires gpg on the host"
        [[ -n "${GPG_KEY_ID}" ]] || log_error "SIGN_ARTIFACTS=1 requires DEFSIEM_GPG_KEY_ID in the environment"
        gpg --batch --list-secret-keys "${GPG_KEY_ID}" >/dev/null 2>&1 \
            || log_error "GPG secret key '${GPG_KEY_ID}' not found in ${GNUPGHOME:-~/.gnupg}"
        for pkg in "${artifacts[@]}"; do _sign_detached "${pkg}"; done
    else
        log_warn "SIGN_ARTIFACTS=0: artifacts are UNSIGNED (acceptable for QA, never for release)."
    fi
    _sign_write_checksums
    if [[ "${SIGN_ARTIFACTS}" -eq 1 && -s "${OUTPUT_DIR_ABS}/SHA256SUMS" ]]; then
        _sign_detached "${OUTPUT_DIR_ABS}/SHA256SUMS"
    fi
    _sign_write_provenance
    mark_step_done "signing"
}
