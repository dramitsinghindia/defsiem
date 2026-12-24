#!/usr/bin/env bash
# =============================================================================
# defsiem_build.sh - DefSIEM build, packaging and release orchestrator
# -----------------------------------------------------------------------------
# Usage: sudo ./defsiem_build.sh [--target TARGET] [--resume|--force-restart|--clean]
#   Targets: all | test | wheel | offline | image | sbom | sign | smoke
# Every phase is checkpointed (lib/state.sh) so an interrupted run resumes.
# =============================================================================
set -Eeuo pipefail

BASE_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
cd "${BASE_DIR}"
export BASE_DIR
export LIB_DIR="${BASE_DIR}/lib"

VALID_TARGETS="all test wheel offline image sbom sign smoke"

usage() {
    cat <<USAGE
DefSIEM build suite

Usage: sudo ./defsiem_build.sh [options]

Options:
  --target TARGET    One of: ${VALID_TARGETS// /, } (default: all)
  --resume           Resume from the last completed phase (default behaviour)
  --force-restart    Discard checkpoints, build and output directories, then run
  --clean            Remove build and output directories and exit
  --version          Print the DefSIEM version and exit
  -h, --help         Show this help

Phases (target all): test -> wheel -> offline -> image -> sbom -> sign -> smoke

Environment:
  DEFSIEM_GPG_KEY_ID   GPG key id for detached signatures (SIGN_ARTIFACTS=1)
  QA_KEEP_CLUSTER=1    Keep the kind QA cluster after --target smoke
USAGE
}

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
        --version) sed -n 's/^__version__ = "\(.*\)"/\1/p' "${BASE_DIR}/src/defsiem/__init__.py"; exit 0 ;;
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

[[ -f "build_settings.conf" ]] || { echo "ERROR: build_settings.conf not found in ${BASE_DIR}." >&2; exit 1; }
# shellcheck source=build_settings.conf
source "build_settings.conf"
BUILD_DIR_ABS="$(realpath -m "${BUILD_DIR}")"
OUTPUT_DIR_ABS="$(realpath -m "${OUTPUT_DIR}")"
export BUILD_DIR_ABS OUTPUT_DIR_ABS

for lib_file in "${LIB_DIR}"/*.sh; do
    # shellcheck source=/dev/null
    source "${lib_file}"
done

trap 'error_handler "$?" "${LINENO}" "${BASH_COMMAND}"' ERR

code_version="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/defsiem/__init__.py)"
[[ "${code_version}" == "${VERSION}" ]] \
    || log_error "VERSION=${VERSION} in build_settings.conf does not match src/defsiem/__init__.py (${code_version})"

mkdir -p "${BUILD_DIR_ABS}"
exec 9>"${BUILD_DIR_ABS}/.defsiem_build.lock"
flock -n 9 || log_error "Another defsiem_build.sh run holds ${BUILD_DIR_ABS}/.defsiem_build.lock"

wants() {
    local t
    [[ "${TARGET}" == "all" ]] && return 0
    for t in "$@"; do [[ "${TARGET}" == "${t}" ]] && return 0; done
    return 1
}

if [[ ${CLEAN} -eq 1 ]]; then
    log_info "Cleaning build and output directories..."
    rm -rf "${OUTPUT_DIR_ABS:?}"
    find "${BUILD_DIR_ABS:?}" -mindepth 1 -maxdepth 1 ! -name '.defsiem_build.lock' -exec rm -rf {} +
    exit 0
fi
if [[ ${FORCE_RESTART} -eq 1 ]]; then
    clear_all_states
    rm -rf "${OUTPUT_DIR_ABS:?}"
    find "${BUILD_DIR_ABS:?}" -mindepth 1 -maxdepth 1 ! -name '.defsiem_build.lock' -exec rm -rf {} +
fi

log_info "DefSIEM ${VERSION} build | target=${TARGET} | commit=$(git rev-parse --short HEAD 2>/dev/null || echo n/a)"
mkdir -p "${OUTPUT_DIR_ABS}"/{dist,offline,images,sbom,provenance}

check_state_drift
check_host_prereqs
setup_host_user

if [[ ${RUN_TESTS} -eq 1 ]] && wants test; then build_tests; fi
if wants wheel offline; then build_wheel; fi
if [[ ${BUILD_OFFLINE} -eq 1 ]] && wants offline; then build_offline; fi
if [[ ${BUILD_IMAGE} -eq 1 ]] && wants image; then build_image; fi
if [[ ${GENERATE_SBOM} -eq 1 ]] && wants sbom; then generate_sboms; fi
if wants sign; then sign_artifacts; fi
if [[ ${SMOKE_TESTS} -eq 1 ]] && wants smoke; then run_integration_tests; fi

log_success "DefSIEM build completed (target=${TARGET})."
emit_telemetry "SUCCESS" "Build finished (target=${TARGET})."
