#!/usr/bin/env bash
generate_sboms() {
    if is_step_done "sbom_scan"; then return; fi
    log_info "Generating SBOMs and running Vulnerability Scans..."
    
    # We run Syft and Grype via their official containers
    find "${OUTPUT_DIR_ABS}" \( -name "*.rpm" -o -name "*.deb" -o -name "*.msi" \) -print0 | while IFS= read -r -d '' pkg; do
        local pkg_name=$(basename "$pkg")
        log_info "Generating SBOM for ${pkg_name}..."
        ${CONTAINER_RUNTIME} run --rm -v "${OUTPUT_DIR_ABS}:/output:z" docker.io/anchore/syft:latest packages file:/output/${pkg#${OUTPUT_DIR_ABS}/} -o spdx-json > "${OUTPUT_DIR_ABS}/sbom/${pkg_name}.spdx.json"
        
        if [[ "${RUN_VULN_SCAN}" -eq 1 ]]; then
            log_info "Scanning ${pkg_name} with Grype..."
            local fail_flag=""
            [[ "${FAIL_ON_CRITICAL_VULN}" -eq 1 ]] && fail_flag="--fail-on critical"
            ${CONTAINER_RUNTIME} run --rm -v "${OUTPUT_DIR_ABS}/sbom:/sbom:z" docker.io/anchore/grype:latest sbom:/sbom/${pkg_name}.spdx.json ${fail_flag} || log_error "Critical vulnerabilities found in ${pkg_name}"
        fi
    done
    mark_step_done "sbom_scan"
}
