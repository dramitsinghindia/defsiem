#!/usr/bin/env bash
build_deb() {
    local os_id="$1"
    local container_img="$2"
    local output_subdir="$3"
    
    if is_step_done "deb_${os_id}"; then return; fi
    log_info "Starting isolated Debian build for ${os_id}..."

    local BUILD_SCRIPT="${BUILD_DIR_ABS}/build_deb_${os_id}.sh"
    cat << EOF > "${BUILD_SCRIPT}"
#!/bin/bash
set -Eeuo pipefail
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}"
export DEBIAN_FRONTEND=noninteractive

apt-get update -y
apt-get install -y build-essential devscripts equivs curl tar cmake libssl-dev libcurl4-openssl-dev libsystemd-dev libz-dev sqlite3 ccache

mkdir -p /workspace/build/deb_tmp
cd /workspace/build/deb_tmp
tar -xzf /workspace/output/source/${BRAND_NAME}-${VERSION}.tar.gz
cd defsiem-src
cp -r /workspace/build/defsiem-packages/debs/SPECS/${BRAND_SERVICE_NAME}/debian ./debian

mk-build-deps --install --tool='apt-get -o Debug::pkgProblemResolver=yes --no-install-recommends -y' debian/control

export CCACHE_DIR=/workspace/ccache
export PATH="/usr/lib/ccache:\$PATH"
export MAKEFLAGS="-j\$(nproc)"

dpkg-buildpackage -us -uc -b -j\$(nproc)

mkdir -p /workspace/output/debs/${output_subdir}
cp ../*.deb /workspace/output/debs/${output_subdir}/
chown -R ${HOST_UID}:${HOST_GID} /workspace/output/debs/${output_subdir}/
EOF
    chmod +x "${BUILD_SCRIPT}"

    ${CONTAINER_RUNTIME} run --rm \
        -v "${BUILD_DIR_ABS}:/workspace/build:z" \
        -v "${OUTPUT_DIR_ABS}:/workspace/output:z" \
        -v "${CCACHE_DIR}:/workspace/ccache:z" \
        "${container_img}" bash "/workspace/build/build_deb_${os_id}.sh"
        
    mark_step_done "deb_${os_id}"
}
