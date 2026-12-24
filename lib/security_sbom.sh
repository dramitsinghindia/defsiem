#!/usr/bin/env bash
# =============================================================================
# lib/security_sbom.sh - Phase 6: SPDX SBOM (Syft) + vulnerability gate (Grype)
# Images are pinned in build_settings.conf (SYFT_IMAGE / GRYPE_IMAGE).
# Reports: output/sbom/<pkg>.spdx.json and output/sbom/<pkg>.grype.json
# =============================================================================
generate_sboms() {
    if is_step_done "sbom_scan"; then return; fi
    log_info "Phase 6: Generating SBOMs and running vulnerability scans..."

    local pkg pkg_name rel count=0 failed=()
    local -a grype_fail=()
    [[ "${FAIL_ON_CRITICAL_VULN}" -eq 1 ]] && grype_fail=(--fail-on critical)

    while IFS= read -r -d '' pkg; do
        pkg_name="$(basename "${pkg}")"
        rel="${pkg#"${OUTPUT_DIR_ABS}"/}"
        log_info "SBOM: ${pkg_name}"
        ${CONTAINER_RUNTIME} run --rm -v "${OUTPUT_DIR_ABS}:/output:ro,z" "${SYFT_IMAGE}" \
            scan "file:/output/${rel}" -o spdx-json > "${OUTPUT_DIR_ABS}/sbom/${pkg_name}.spdx.json"
        count=$(( count + 1 ))

        if [[ "${RUN_VULN_SCAN}" -eq 1 ]]; then
            log_info "Grype: ${pkg_name}"
            if ! ${CONTAINER_RUNTIME} run --rm -v "${OUTPUT_DIR_ABS}/sbom:/sbom:ro,z" "${GRYPE_IMAGE}" \
                    "sbom:/sbom/${pkg_name}.spdx.json" -o json "${grype_fail[@]}" \
                    > "${OUTPUT_DIR_ABS}/sbom/${pkg_name}.grype.json"; then
                failed+=("${pkg_name}")
            fi
        fi
    done < <(find "${OUTPUT_DIR_ABS}" -type f \( -name "*.rpm" -o -name "*.deb" -o -name "*.msi" \) \
                -not -path "*/qa-k8s-diagnostics/*" -print0 | sort -z)

    (( count > 0 )) || log_warn "No packages found to scan under ${OUTPUT_DIR_ABS}."
    if (( ${#failed[@]} > 0 )); then
        log_error "Critical vulnerabilities (or scan errors) in: ${failed[*]} (see output/sbom/*.grype.json)"
    fi
    mark_step_done "sbom_scan"
}
