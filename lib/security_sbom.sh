#!/usr/bin/env bash
# =============================================================================
# lib/security_sbom.sh - SPDX SBOMs (Syft) + vulnerability gate (Grype)
# Scans every shipped artifact: each offline installer's wheelhouse and the
# OCI image. Images are pinned in build_settings.conf (SYFT_IMAGE / GRYPE_IMAGE).
# Reports: output/sbom/<artifact>.spdx.json and output/sbom/<artifact>.grype.json
# =============================================================================
_sbom_scan() {
    # _sbom_scan NAME SYFT_SOURCE  (source path is relative to /output in the container)
    local name="$1" source="$2"
    log_info "SBOM: ${name}"
    ${CONTAINER_RUNTIME} run --rm -v "${OUTPUT_DIR_ABS}:/output:ro,z" "${SYFT_IMAGE}" \
        scan "${source}" -o spdx-json > "${OUTPUT_DIR_ABS}/sbom/${name}.spdx.json"
    if [[ "${RUN_VULN_SCAN}" -eq 1 ]]; then
        local report="${OUTPUT_DIR_ABS}/sbom/${name}.grype.json" fixable
        if ! ${CONTAINER_RUNTIME} run --rm -v "${OUTPUT_DIR_ABS}/sbom:/sbom:ro,z" "${GRYPE_IMAGE}" \
                "sbom:/sbom/${name}.spdx.json" -o json > "${report}"; then
            log_warn "Grype failed for ${name}"
            SBOM_FAILED+=("${name} (scan error)")
            return 0
        fi
        # Gate on CRITICAL findings that have a fix available: those are actionable now.
        # Unfixed findings stay in the published report for risk acceptance.
        fixable="$(jq -r '[.matches[] | select(.vulnerability.severity == "Critical"
                                           and .vulnerability.fix.state == "fixed")
                          | "\(.artifact.name)@\(.artifact.version): \(.vulnerability.id) -> \(.vulnerability.fix.versions | join("/"))"]
                         | unique | .[]' "${report}")"
        log_info "Grype ${name}: $(jq '.matches | length' "${report}") finding(s), $(jq '[.matches[] | select(.vulnerability.severity == "Critical")] | length' "${report}") critical"
        if [[ -n "${fixable}" && "${FAIL_ON_CRITICAL_VULN}" -eq 1 ]]; then
            log_warn "Fixable critical vulnerabilities in ${name}:"$'\n'"${fixable}"
            SBOM_FAILED+=("${name}")
        fi
    fi
}

generate_sboms() {
    if is_step_done "sbom_scan"; then return 0; fi
    log_info "Phase: SBOM generation and vulnerability scanning..."
    SBOM_FAILED=()
    local dir archive n=0
    for dir in "${OUTPUT_DIR_ABS}"/offline/defsiem-*/; do
        [[ -d "${dir}wheelhouse" ]] || continue
        _sbom_scan "$(basename "${dir}")" "dir:/output/offline/$(basename "${dir}")/wheelhouse"
        n=$((n + 1))
    done
    for archive in "${OUTPUT_DIR_ABS}"/images/*.oci.tar; do
        [[ -f "${archive}" ]] || continue
        _sbom_scan "$(basename "${archive}" .oci.tar)" "oci-archive:/output/images/$(basename "${archive}")"
        n=$((n + 1))
    done
    (( n > 0 )) || log_warn "No offline installers or images found to scan (run --target offline/image first)."
    if (( ${#SBOM_FAILED[@]} > 0 )); then
        log_error "Critical vulnerabilities (or scan errors) in: ${SBOM_FAILED[*]} (see output/sbom/*.grype.json)"
    fi
    mark_step_done "sbom_scan"
}
