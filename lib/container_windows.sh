#!/usr/bin/env bash
build_windows_msi() {
    if is_step_done "windows_msi"; then return; fi
    log_info "Phase 7: Building Windows Agent MSI..."

    local BUILD_SCRIPT="${BUILD_DIR_ABS}/build_win_msi.sh"
    cat << EOF > "${BUILD_SCRIPT}"
#!/bin/bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}"

apt-get update -y
apt-get install -y build-essential mingw-w64 cmake wixl make zip unzip curl ccache

cd /workspace/build/defsiem-src/src
export CCACHE_DIR=/workspace/ccache
export PATH="/usr/lib/ccache:\$PATH"

make deps -j\$(nproc) TARGET=winagent
make -j\$(nproc) TARGET=winagent

cd win32
wixl -o /workspace/output/windows/${BRAND_SERVICE_NAME}-${VERSION}.msi ${BRAND_NAME}-installer.wxs

chown -R ${HOST_UID}:${HOST_GID} /workspace/output/windows/
EOF
    chmod +x "${BUILD_SCRIPT}"

    ${CONTAINER_RUNTIME} run --rm \
        -v "${BUILD_DIR_ABS}:/workspace/build:z" \
        -v "${OUTPUT_DIR_ABS}:/workspace/output:z" \
        -v "${CCACHE_DIR}:/workspace/ccache:z" \
        "docker.io/ubuntu:22.04" bash "/workspace/build/build_win_msi.sh"
        
    mark_step_done "windows_msi"
}
