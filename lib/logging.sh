#!/usr/bin/env bash
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Ensure output directory exists before attempting to write log
mkdir -p "${OUTPUT_DIR_ABS}"
exec > >(tee -a "${OUTPUT_DIR_ABS}/build_$(date +%Y%m%d).log") 2>&1

log_info()    { echo -e "${BLUE}[INFO] $(date -u +'%Y-%m-%dT%H:%M:%SZ') - $1${NC}"; }
log_success() { echo -e "${GREEN}[SUCCESS] $(date -u +'%Y-%m-%dT%H:%M:%SZ') - $1${NC}"; }
log_warn()    { echo -e "${YELLOW}[WARN] $(date -u +'%Y-%m-%dT%H:%M:%SZ') - $1${NC}"; }
log_error()   { echo -e "${RED}[ERROR] $(date -u +'%Y-%m-%dT%H:%M:%SZ') - $1${NC}"; exit 1; }

emit_telemetry() {
    local status="$1"
    local message="$2"
    if [[ "${ENABLE_TELEMETRY}" == "1" && -n "${SLACK_WEBHOOK_URL:-}" ]]; then
        local payload="{\"text\": \"*DefSIEM Build ${status}*: ${message} (Version: ${VERSION})\"}"
        curl -s -X POST -H 'Content-type: application/json' --data "${payload}" "${SLACK_WEBHOOK_URL}" || true
    fi
}

error_handler() {
    local exit_code=$1
    local line_no=$2
    local command="$3"
    log_error "Command '${command}' failed at line ${line_no} with exit code ${exit_code}."
    emit_telemetry "FAILED" "Command '${command}' failed at line ${line_no}."
    exit "${exit_code}"
}
