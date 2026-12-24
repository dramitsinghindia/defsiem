#!/usr/bin/env bash
build_rpm() {
    local os_id="$1"
    local container_img="$2"
    local target_type="$3"
    local output_subdir="$4"
    local spec_name="${BRAND_NAME}-${target_type}.spec"
    
    if is_step_done "rpm_${os_id}_${target_type}"; then return; fi
    log_info "Starting isolated ${target_type} build for ${os_id} in ${container_img}..."

    local BUILD_SCRIPT="${BUILD_DIR_ABS}/build_${target_type}_${os_id}.sh"
    cat << EOF > "${BUILD_SCRIPT}"
#!/bin/bash
set -Eeuo pipefail
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}"

if grep -q "release 8" /etc/redhat-release; then
    dnf install -y epel-release dnf-plugins-core
    dnf config-manager --set-enabled powertools || true
else
    dnf install -y epel-release dnf-plugins-core
    dnf config-manager --set-enabled crb || true
fi

dnf install -y rpm-build rpmdevtools gcc make cmake gcc-c++ systemd-devel zlib-devel openssl-devel libcurl-devel sqlite-devel automake autoconf libtool tar sudo ccache

rpmdev-setuptree
cp /workspace/output/source/${BRAND_NAME}-${VERSION}.tar.gz ~/rpmbuild/SOURCES/
cp /workspace/build/defsiem-packages/rpms/SPECS/${spec_name} ~/rpmbuild/SPECS/
sed -i "s/^Version:.*/Version: ${VERSION}/g" ~/rpmbuild/SPECS/${spec_name}

export CCACHE_DIR=/workspace/ccache
export PATH="/usr/lib64/ccache:\$PATH"
export MAKEFLAGS="-j\$(nproc)"

rpmbuild -ba ~/rpmbuild/SPECS/${spec_name} --define "_smp_mflags -j\$(nproc)"

mkdir -p /workspace/output/rpms/${output_subdir}
cp ~/rpmbuild/RPMS/x86_64/*.rpm /workspace/output/rpms/${output_subdir}/
chown -R ${HOST_UID}:${HOST_GID} /workspace/output/rpms/${output_subdir}/
EOF
    chmod +x "${BUILD_SCRIPT}"

    ${CONTAINER_RUNTIME} run --rm \
        -v "${BUILD_DIR_ABS}:/workspace/build:z" \
        -v "${OUTPUT_DIR_ABS}:/workspace/output:z" \
        -v "${CCACHE_DIR}:/workspace/ccache:z" \
        "${container_img}" bash "/workspace/build/build_${target_type}_${os_id}.sh"
        
    mark_step_done "rpm_${os_id}_${target_type}"
}
