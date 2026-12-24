#!/usr/bin/env bash
# =============================================================================
# defsiem_build.sh - Tier-0 Enterprise Master Orchestrator
# -----------------------------------------------------------------------------
# Usage: sudo ./defsiem_build.sh [--target TARGET] [--resume|--force-restart|--clean]
#   Targets: all | source | manager | agents | windows | sbom | sign | smoke
# Every phase is checkpointed (lib/state.sh) so an interrupted run resumes.
# =============================================================================
set -Eeuo pipefail

DEFSIEM_SUITE_VERSION="6.1.0"

# Always run from the suite root, regardless of the caller's working directory.
BASE_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
cd "${BASE_DIR}"
export BASE_DIR
export LIB_DIR="${BASE_DIR}/lib"

VALID_TARGETS="all source manager agents windows sbom sign smoke"

usage() {
    cat <<USAGE
DefSIEM Tier-0 Build Suite v${DEFSIEM_SUITE_VERSION}

Usage: sudo ./defsiem_build.sh [options]

Options:
  --target TARGET    One of: ${VALID_TARGETS// /, } (default: all)
  --resume           Resume from the last completed phase (default behaviour)
  --force-restart    Discard checkpoints, build and output directories, then run
  --clean            Remove build, output and ccache directories and exit
  --version          Print the suite version and exit
  -h, --help         Show this help

Environment (secrets are never read from files in the repo):
  DEFSIEM_GPG_KEY_ID       GPG key id for RPM/DEB/checksum signing (SIGN_ARTIFACTS=1)
  DEFSIEM_WIN_CERT_PASS    Authenticode PKCS#12 password for the MSI (SIGN_ARTIFACTS=1)
  QA_KEEP_CLUSTER=1        Keep the kind QA cluster after --target smoke
USAGE
}

# ---- Arguments (parsed before loading modules so --help needs no config) ----
FORCE_RESTART=0
CLEAN=0
TARGET="all"
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --resume) shift ;;
        --force-restart) FORCE_RESTART=1; shift ;;
        --clean) CLEAN=1; shift ;;
        --target)
            [[ $# -ge 2 ]] || { echo "ERROR: --target needs a value" >&2; exit 64; }
            TARGET="$2"; shift 2 ;;
        --version) echo "${DEFSIEM_SUITE_VERSION}"; exit 0 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: Unknown parameter: $1" >&2; usage >&2; exit 64 ;;
    esac
done
if [[ " ${VALID_TARGETS} " != *" ${TARGET} "* ]]; then
    echo "ERROR: Invalid --target '${TARGET}'. Valid: ${VALID_TARGETS}" >&2
    exit 64
fi
BUILD_STARTED_ON="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export FORCE_RESTART CLEAN TARGET BUILD_STARTED_ON

# ---- Configuration ----------------------------------------------------------
if [[ ! -f "build_settings.conf" ]]; then
    echo "ERROR: build_settings.conf not found in ${BASE_DIR}." >&2
    exit 1
fi
# shellcheck source=build_settings.conf
source "build_settings.conf"
BUILD_DIR_ABS="$(realpath -m "${BUILD_DIR}")"
OUTPUT_DIR_ABS="$(realpath -m "${OUTPUT_DIR}")"
export BUILD_DIR_ABS OUTPUT_DIR_ABS

# ---- Modules ----------------------------------------------------------------
for lib_file in "${LIB_DIR}"/*.sh; do
    # shellcheck source=/dev/null
    source "${lib_file}"
done

trap 'error_handler "$?" "${LINENO}" "${BASH_COMMAND}"' ERR

# ---- Single-run lock (two concurrent builds would corrupt shared state) -----
mkdir -p "${BUILD_DIR_ABS}"
exec 9>"${BUILD_DIR_ABS}/.defsiem_build.lock"
if ! flock -n 9; then
    log_error "Another defsiem_build.sh run holds ${BUILD_DIR_ABS}/.defsiem_build.lock"
fi

wants() {
    # wants TARGET... -> true if the current --target is 'all' or one of them
    local t
    [[ "${TARGET}" == "all" ]] && return 0
    for t in "$@"; do [[ "${TARGET}" == "${t}" ]] && return 0; done
    return 1
}

if [[ ${CLEAN} -eq 1 ]]; then
    log_info "Safely cleaning build directories and state..."
    rm -rf "${BUILD_DIR_ABS:?}" "${OUTPUT_DIR_ABS:?}" "${CCACHE_DIR:?}"
    exit 0
fi

if [[ ${FORCE_RESTART} -eq 1 ]]; then
    clear_all_states
    rm -rf "${OUTPUT_DIR_ABS:?}"
    find "${BUILD_DIR_ABS:?}" -mindepth 1 -maxdepth 1 ! -name '.defsiem_build.lock' -exec rm -rf {} +
fi

log_info "DefSIEM Tier-0 Build Suite v${DEFSIEM_SUITE_VERSION} | target=${TARGET} | upstream=${WAZUH_TAG}"

# ---- Directory setup --------------------------------------------------------
mkdir -p "${OUTPUT_DIR_ABS}"/{source,rpms/manager,rpms/agents/el8,rpms/agents/el9,rpms/agents/el10,debs/ubuntu2204,debs/ubuntu2404,windows,sbom,provenance}
if [[ "${ENABLE_CCACHE}" -eq 1 ]]; then
    mkdir -p "${CCACHE_DIR}"
    chmod 1777 "${CCACHE_DIR}"
fi

check_state_drift
check_host_prereqs
setup_host_user

# ---- 2. Source cloning -------------------------------------------------------
if ! is_step_done "cloned"; then
    log_info "Phase 2: Cloning Upstream Repositories..."
    rm -rf "${BUILD_DIR_ABS}/defsiem-src" "${BUILD_DIR_ABS}/defsiem-packages"
    git clone --branch "${WAZUH_TAG}" --depth 1 "${WAZUH_REPO}" "${BUILD_DIR_ABS}/defsiem-src"
    git clone --branch "${WAZUH_TAG}" --depth 1 "${PACKAGES_REPO}" "${BUILD_DIR_ABS}/defsiem-packages"
    chown -R "${HOST_UID}:${HOST_GID}" "${BUILD_DIR_ABS}" || true
    mark_step_done "cloned"
fi
# Resolve commits on every run (also when resuming) for provenance.
SRC_COMMIT="$(git -C "${BUILD_DIR_ABS}/defsiem-src" rev-parse HEAD 2>/dev/null || echo unknown)"
PKG_COMMIT="$(git -C "${BUILD_DIR_ABS}/defsiem-packages" rev-parse HEAD 2>/dev/null || echo unknown)"
export SRC_COMMIT PKG_COMMIT

# ---- 3. Protocol-safe semantic rebrand ----------------------------------------
if ! is_step_done "rebranded"; then
    log_info "Phase 3: Deep Protocol-Safe Rebranding & Hardening..."
    execute_rebrand
    mark_step_done "rebranded"
fi

# ---- 4. Reproducible source archive (needed by every package build) ---------
if ! is_step_done "source_archived" && wants source manager agents; then
    log_info "Phase 4: Generating Reproducible Source Archive..."
    SRC_TAR="${OUTPUT_DIR_ABS}/source/${BRAND_NAME}-${VERSION}.tar.gz"
    tar --mtime="@${SOURCE_DATE_EPOCH}" --sort=name --owner=root:0 --group=root:0 \
        --exclude-vcs -czf "${SRC_TAR}" -C "${BUILD_DIR_ABS}" "defsiem-src"
    sha256sum "${SRC_TAR}" | awk '{print $1}' > "${SRC_TAR}.sha256"
    mark_step_done "source_archived"
fi

# ---- 5. Containerised compilation ---------------------------------------------
if wants manager agents; then
    log_info "Phase 5: Containerized Compilation..."
    if [[ ${BUILD_MGR_RPM} -eq 1 ]] && wants manager; then
        build_rpm "el8" "${IMAGE_EL8}" "manager" "manager"
    fi
    if wants agents; then
        [[ ${BUILD_AGENT_EL8} -eq 1 ]]      && build_rpm "el8"  "${IMAGE_EL8}"  "agent" "agents/el8"
        [[ ${BUILD_AGENT_EL9} -eq 1 ]]      && build_rpm "el9"  "${IMAGE_EL9}"  "agent" "agents/el9"
        [[ ${BUILD_AGENT_EL10} -eq 1 ]]     && build_rpm "el10" "${IMAGE_EL10}" "agent" "agents/el10"
        [[ ${BUILD_AGENT_DEB_2204} -eq 1 ]] && build_deb "ubuntu2204" "${IMAGE_UBUNTU_2204}" "ubuntu2204"
        [[ ${BUILD_AGENT_DEB_2404} -eq 1 ]] && build_deb "ubuntu2404" "${IMAGE_UBUNTU_2404}" "ubuntu2404"
    fi
fi

if [[ ${BUILD_WINDOWS_MSI} -eq 1 ]] && wants windows; then
    build_windows_msi
fi

# ---- 6. SBOM & vulnerability scanning -------------------------------------------
if [[ ${GENERATE_SBOM} -eq 1 ]] && wants sbom; then
    generate_sboms
fi

# ---- 7. Signing, checksums & SLSA provenance ---------------------------------------
if wants sign; then
    sign_artifacts
fi

# ---- 8. Geo-distributed HA E2E QA (kind/Podman) ---------------------------------
if [[ ${SMOKE_TESTS} -eq 1 ]] && wants smoke; then
    run_integration_tests
fi

log_success "Tier-0 Build Pipeline Completed Successfully! (target=${TARGET})"
emit_telemetry "SUCCESS" "Build pipeline finished successfully (target=${TARGET})."
