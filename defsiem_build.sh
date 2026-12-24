#!/usr/bin/env bash
# =============================================================================
# defsiem_build.sh - Tier-0 Enterprise Master Orchestrator
# =============================================================================
set -Eeuo pipefail

export BASE_DIR="$(pwd)"
export LIB_DIR="${BASE_DIR}/lib"

# Load Configuration
if [[ ! -f "build_settings.conf" ]]; then
    echo "ERROR: build_settings.conf not found."
    exit 1
fi
source "build_settings.conf"
export BUILD_DIR_ABS=$(realpath "${BUILD_DIR}" 2>/dev/null || echo "${PWD}/${BUILD_DIR#./}")
export OUTPUT_DIR_ABS=$(realpath "${OUTPUT_DIR}" 2>/dev/null || echo "${PWD}/${OUTPUT_DIR#./}")

# Load Framework Modules
for lib_file in "${LIB_DIR}"/*.sh; do
    source "${lib_file}"
done

# Initialize Error Trap (from logging.sh)
trap 'error_handler $? $LINENO $BASH_COMMAND' ERR

# Parse Arguments
export FORCE_RESTART=0
export CLEAN=0
export TARGET="all"

while [[ "$#" -gt 0 ]]; do
    case $1 in
        --resume) shift ;;
        --force-restart) FORCE_RESTART=1; shift ;;
        --clean) CLEAN=1; shift ;;
        --target) TARGET="$2"; shift 2 ;;
        *) log_error "Unknown parameter: $1" ;;
    esac
done

if [[ ${CLEAN} -eq 1 ]]; then
    log_info "Safely cleaning build directories and state..."
    rm -rf "${BUILD_DIR_ABS}" "${OUTPUT_DIR_ABS}" "${CCACHE_DIR}"
    exit 0
fi

if [[ ${FORCE_RESTART} -eq 1 ]]; then
    clear_all_states
    rm -rf "${BUILD_DIR_ABS}" "${OUTPUT_DIR_ABS}"
fi

# Directory Setup
mkdir -p "${BUILD_DIR_ABS}" "${OUTPUT_DIR_ABS}"/{source,rpms/manager,rpms/agents/el8,rpms/agents/el9,rpms/agents/el10,debs/ubuntu2204,debs/ubuntu2404,windows,sbom,provenance}
[[ "${ENABLE_CCACHE}" -eq 1 ]] && mkdir -p "${CCACHE_DIR}" && chmod 777 "${CCACHE_DIR}"

check_state_drift
check_host_prereqs
setup_host_user

# 2. Source Cloning
if ! is_step_done "cloned"; then
    log_info "Phase 2: Cloning Upstream Repositories..."
    rm -rf "${BUILD_DIR_ABS}/defsiem-src" "${BUILD_DIR_ABS}/defsiem-packages"
    git clone --branch "${WAZUH_TAG}" --depth 1 "${WAZUH_REPO}" "${BUILD_DIR_ABS}/defsiem-src"
    git clone --branch "${WAZUH_TAG}" --depth 1 "${PACKAGES_REPO}" "${BUILD_DIR_ABS}/defsiem-packages"
    
    export SRC_COMMIT=$(cd "${BUILD_DIR_ABS}/defsiem-src" && git rev-parse HEAD)
    export PKG_COMMIT=$(cd "${BUILD_DIR_ABS}/defsiem-packages" && git rev-parse HEAD)
    
    chown -R "${HOST_UID}:${HOST_GID}" "${BUILD_DIR_ABS}" || true
    mark_step_done "cloned"
fi

# 3. Protocol-Safe Semantic Rebrand
if ! is_step_done "rebranded"; then
    log_info "Phase 3: Deep Protocol-Safe Rebranding & Hardening..."
    execute_rebrand
    mark_step_done "rebranded"
fi

# 4. Source Archive & Reproducibility Prep
if ! is_step_done "source_archived"; then
    if [[ "$TARGET" == "all" || "$TARGET" == "source" ]]; then
        log_info "Phase 4: Generating Reproducible Source Archive..."
        SRC_TAR="${OUTPUT_DIR_ABS}/source/${BRAND_NAME}-${VERSION}.tar.gz"
        tar --mtime="@${SOURCE_DATE_EPOCH}" --sort=name --owner=root:0 --group=root:0 -czf "${SRC_TAR}" -C "${BUILD_DIR_ABS}" "defsiem-src"
        sha256sum "${SRC_TAR}" | awk '{print $1}' > "${SRC_TAR}.sha256"
        mark_step_done "source_archived"
    fi
fi

# 5. Build Execution
if [[ "$TARGET" == "all" || "$TARGET" == "manager" || "$TARGET" == "agents" ]]; then
    log_info "Phase 5: Containerized Compilation..."
    [[ ${BUILD_MGR_RPM} -eq 1 && ("$TARGET" == "all" || "$TARGET" == "manager") ]] && build_rpm "el8" "rockylinux:8" "manager" "manager"
    [[ ${BUILD_AGENT_EL8} -eq 1 && ("$TARGET" == "all" || "$TARGET" == "agents") ]] && build_rpm "el8" "rockylinux:8" "agent" "agents/el8"
    [[ ${BUILD_AGENT_EL9} -eq 1 && ("$TARGET" == "all" || "$TARGET" == "agents") ]] && build_rpm "el9" "rockylinux:9" "agent" "agents/el9"
    [[ ${BUILD_AGENT_DEB_2204} -eq 1 && ("$TARGET" == "all" || "$TARGET" == "agents") ]] && build_deb "ubuntu2204" "ubuntu:22.04" "agents/ubuntu2204"
    [[ ${BUILD_AGENT_DEB_2404} -eq 1 && ("$TARGET" == "all" || "$TARGET" == "agents") ]] && build_deb "ubuntu2404" "ubuntu:24.04" "agents/ubuntu2404"
fi

if [[ ${BUILD_WINDOWS_MSI} -eq 1 ]] && [[ "$TARGET" == "all" || "$TARGET" == "windows" ]]; then
    build_windows_msi
fi

# 6. SBOM & Security Scans
if [[ ${GENERATE_SBOM} -eq 1 ]]; then
    generate_sboms
fi

# 7. Supply Chain Provenance & Signing
if [[ ${SIGN_ARTIFACTS} -eq 1 ]]; then
    sign_artifacts
fi

# 8. QA Integration Testing
if [[ ${SMOKE_TESTS} -eq 1 ]] && [[ "$TARGET" == "all" || "$TARGET" == "smoke" ]]; then
    run_integration_tests
fi

log_success "Tier-0 Build Pipeline Completed Successfully!"
emit_telemetry "SUCCESS" "Build pipeline finished successfully."
