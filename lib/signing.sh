#!/usr/bin/env bash
# =============================================================================
# lib/signing.sh - Phase 7: artifact signing, checksums and SLSA v1 provenance
# -----------------------------------------------------------------------------
# Always produced (signed or not):
#   output/SHA256SUMS                              checksums of every package
#   output/provenance/slsa-provenance.json         in-toto Statement v1 / SLSA v1
# Produced only with SIGN_ARTIFACTS=1:
#   RPMs   signed in place     (rpmsign, key DEFSIEM_GPG_KEY_ID in $GNUPGHOME)
#   DEBs   <pkg>.deb.asc       (detached armored GPG signature)
#   MSI    signed in place     (osslsigncode, Authenticode PKCS#12 + timestamp)
#   output/SHA256SUMS.asc      (detached signature over the checksum list)
# Secrets come from the environment only; the MSI password is handed to
# osslsigncode through a 0600 file, never on argv.
# =============================================================================

: "${WINDOWS_TIMESTAMP_URL:=http://timestamp.digicert.com}"

_sign_collect_artifacts() {
    # Prints NUL-separated package paths in a stable order.
    find "${OUTPUT_DIR_ABS}" -type f \( -name "*.rpm" -o -name "*.deb" -o -name "*.msi" \) \
        -not -path "*/qa-k8s-diagnostics/*" -print0 | sort -z
}

_sign_preflight() {
    local have_rpm="$1" have_deb="$2" have_msi="$3"
    command -v gpg >/dev/null 2>&1 || log_error "SIGN_ARTIFACTS=1 requires gpg on the host"
    [[ -n "${GPG_KEY_ID}" ]] || log_error "SIGN_ARTIFACTS=1 requires DEFSIEM_GPG_KEY_ID in the environment"
    gpg --batch --list-secret-keys "${GPG_KEY_ID}" >/dev/null 2>&1 \
        || log_error "GPG secret key '${GPG_KEY_ID}' not found in ${GNUPGHOME:-~/.gnupg}"
    if (( have_rpm )); then
        command -v rpmsign >/dev/null 2>&1 || log_error "RPMs present but rpmsign is missing (dnf install rpm-sign)"
    fi
    if (( have_msi )); then
        command -v osslsigncode >/dev/null 2>&1 || log_error "MSI present but osslsigncode is missing"
        # shellcheck disable=SC2153 # WINDOWS_CERT_PATH is defined in build_settings.conf
        [[ -r "${WINDOWS_CERT_PATH}" ]] || log_error "Authenticode certificate not readable: ${WINDOWS_CERT_PATH}"
        [[ -n "${WINDOWS_CERT_PASS}" ]] || log_error "MSI signing requires DEFSIEM_WIN_CERT_PASS in the environment"
    fi
    : "${have_deb}"
}

_sign_rpm() {
    local pkg="$1"
    rpmsign --addsign --define "_gpg_name ${GPG_KEY_ID}" --define "_gpg_digest_algo sha256" "${pkg}" >/dev/null
    log_info "Signed RPM $(basename "${pkg}")"
}

_sign_detached() {
    local file="$1"
    gpg --batch --quiet --no-auto-check-trustdb --yes --local-user "${GPG_KEY_ID}" --armor --detach-sign --output "${file}.asc" "${file}"
    gpg --batch --verify "${file}.asc" "${file}" >/dev/null 2>&1 \
        || log_error "Detached signature verification failed for $(basename "${file}")"
    log_info "Signed $(basename "${file}") -> $(basename "${file}").asc"
}

_sign_msi() {
    local pkg="$1" passfile signed
    passfile="$(mktemp)"
    signed="${pkg%.msi}.signed.msi"
    chmod 600 "${passfile}"
    printf '%s' "${WINDOWS_CERT_PASS}" > "${passfile}"
    if ! osslsigncode sign -pkcs12 "${WINDOWS_CERT_PATH}" -readpass "${passfile}" \
            -h sha256 -n "${BRAND_NAME_PROPER} Agent" -i "https://github.com/dramitsinghindia/defsiem" \
            -ts "${WINDOWS_TIMESTAMP_URL}" -in "${pkg}" -out "${signed}" >/dev/null; then
        rm -f "${passfile}" "${signed}"
        log_error "Authenticode signing failed for $(basename "${pkg}")"
    fi
    rm -f "${passfile}"
    mv -f "${signed}" "${pkg}"
    log_info "Authenticode-signed $(basename "${pkg}")"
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
        --arg src_repo "${WAZUH_REPO}" --arg src_commit "${SRC_COMMIT:-unknown}" \
        --arg pkg_repo "${PACKAGES_REPO}" --arg pkg_commit "${PKG_COMMIT:-unknown}" \
        --arg suite_commit "$(git -C "${BASE_DIR}" rev-parse HEAD 2>/dev/null || echo unknown)" \
        --arg tag "${WAZUH_TAG}" --arg version "${VERSION}" --arg target "${TARGET}" \
        --arg epoch "${SOURCE_DATE_EPOCH}" \
        --arg started "${BUILD_STARTED_ON:-}" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --arg signed "${SIGN_ARTIFACTS}" '
      {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": $subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
          "buildDefinition": {
            "buildType": "https://github.com/dramitsinghindia/defsiem/build/v1",
            "externalParameters": { "upstreamTag": $tag, "version": $version, "target": $target },
            "internalParameters": { "SOURCE_DATE_EPOCH": $epoch, "signed": ($signed == "1") },
            "resolvedDependencies": [
              { "uri": ("git+" + $src_repo), "digest": { "gitCommit": $src_commit } },
              { "uri": ("git+" + $pkg_repo), "digest": { "gitCommit": $pkg_commit } },
              { "uri": "git+https://github.com/dramitsinghindia/defsiem", "digest": { "gitCommit": $suite_commit } }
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
    if is_step_done "signing"; then return; fi
    log_info "Phase 7: Signing, checksums and SLSA provenance (SIGN_ARTIFACTS=${SIGN_ARTIFACTS})..."

    local -a artifacts=()
    local pkg have_rpm=0 have_deb=0 have_msi=0
    while IFS= read -r -d '' pkg; do
        artifacts+=("${pkg}")
        case "${pkg}" in
            *.rpm) have_rpm=1 ;;
            *.deb) have_deb=1 ;;
            *.msi) have_msi=1 ;;
        esac
    done < <(_sign_collect_artifacts)
    (( ${#artifacts[@]} > 0 )) || log_warn "No packages found under ${OUTPUT_DIR_ABS}; provenance will be empty."

    if [[ "${SIGN_ARTIFACTS}" -eq 1 && ${#artifacts[@]} -gt 0 ]]; then
        _sign_preflight "${have_rpm}" "${have_deb}" "${have_msi}"
        for pkg in "${artifacts[@]}"; do
            case "${pkg}" in
                *.rpm) _sign_rpm "${pkg}" ;;
                *.deb) _sign_detached "${pkg}" ;;
                *.msi) _sign_msi "${pkg}" ;;
            esac
        done
    elif [[ "${SIGN_ARTIFACTS}" -ne 1 ]]; then
        log_warn "SIGN_ARTIFACTS=0: packages are UNSIGNED (acceptable for QA, never for release)."
    fi

    # Checksums must be computed AFTER in-place signing (RPM/MSI bytes change).
    _sign_write_checksums
    if [[ "${SIGN_ARTIFACTS}" -eq 1 && -s "${OUTPUT_DIR_ABS}/SHA256SUMS" ]]; then
        _sign_detached "${OUTPUT_DIR_ABS}/SHA256SUMS"
    fi
    _sign_write_provenance
    mark_step_done "signing"
}
