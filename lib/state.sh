#!/usr/bin/env bash

# Explicitly export STATE_DIR to avoid implicit global dependency issues
export STATE_DIR="${BUILD_DIR_ABS}/.build_state"

check_state_drift() {
    mkdir -p "${STATE_DIR}"
    
    CURRENT_CONF_HASH=$(md5sum build_settings.conf | awk '{print $1}')
    if [[ -f "${STATE_DIR}/.conf_hash" ]]; then
        OLD_HASH=$(cat "${STATE_DIR}/.conf_hash")
        if [[ "$CURRENT_CONF_HASH" != "$OLD_HASH" ]]; then
            log_warn "Configuration drift detected! Invalidating previous build state."
            rm -f "${STATE_DIR}"/.state_*_done
            rm -rf "${BUILD_DIR_ABS}/defsiem-src" "${BUILD_DIR_ABS}/defsiem-packages"
        fi
    fi
    echo "$CURRENT_CONF_HASH" > "${STATE_DIR}/.conf_hash"
}

is_step_done() { [[ -f "${STATE_DIR}/.state_$1_done" ]]; }
mark_step_done() { touch "${STATE_DIR}/.state_$1_done"; log_success "Phase '$1' completed."; }
clear_all_states() { rm -f "${BUILD_DIR_ABS}/.build_state"/.state_*_done; log_info "Build state cleared."; }

check_host_prereqs() {
    for cmd in git tar sed uuidgen sha256sum md5sum curl "${CONTAINER_RUNTIME}"; do
        if ! command -v "$cmd" &> /dev/null; then
            log_error "Host prerequisite missing: $cmd"
        fi
    done
}

setup_host_user() {
    if [[ $EUID -ne 0 ]]; then
        export HOST_UID=$(id -u)
        export HOST_GID=$(id -g)
    else
        if ! getent group "defsiem" >/dev/null; then groupadd -r "defsiem"; fi
        if ! getent passwd "defsiem" >/dev/null; then useradd -r -g "defsiem" -d "${BUILD_DIR_ABS}" -s /sbin/nologin "defsiem"; fi
        export HOST_UID=$(id -u defsiem)
        export HOST_GID=$(id -g defsiem)
    fi
}
