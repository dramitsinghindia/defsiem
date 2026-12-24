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
log_error()   {
    echo -e "${RED}[ERROR] $(date -u +'%Y-%m-%dT%H:%M:%SZ') - $1${NC}"
    [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::error title=defsiem_build::${1//$'\n'/%0A}"
    exit 1
}

emit_telemetry() {
    local status="$1"
    local message="$2"
    if [[ "${ENABLE_TELEMETRY:-0}" == "1" && -n "${SLACK_WEBHOOK_URL:-}" ]]; then
        # jq-free JSON escaping of quotes/backslashes; payload never on argv.
        local host text
        host="$(hostname -s 2>/dev/null || echo unknown)"
        text="*DefSIEM Build ${status}*: ${message} (Version: ${VERSION:-unknown}, host: ${host})"
        text="${text//\\/\\\\}"; text="${text//\"/\\\"}"
        printf '{"text": "%s"}' "${text}" | curl -s --max-time 10 -X POST \
            -H 'Content-type: application/json' --data-binary @- "${SLACK_WEBHOOK_URL}" >/dev/null || true
    fi
}

error_handler() {
    local exit_code="$1"
    local line_no="$2"
    local command="$3"
    trap - ERR
    # Notify BEFORE logging: log_error exits the process.
    emit_telemetry "FAILED" "Command '${command}' failed at line ${line_no} (exit ${exit_code})."
    echo -e "${RED}[ERROR] $(date -u +'%Y-%m-%dT%H:%M:%SZ') - Command '${command}' failed at line ${line_no} with exit code ${exit_code}.${NC}"
    [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::error title=defsiem_build::Command '${command}' failed (line ${line_no}, exit ${exit_code})"
    exit "${exit_code}"
}
