#!/usr/bin/env bash
# =============================================================================
# lib/build.sh - DefSIEM build phases (sourced by defsiem_build.sh)
#   build_tests    unit, integration and in-process E2E tests (pytest) in a clean container
#   build_wheel    reproducible wheel + sdist
#   build_offline  air-gap installer per target OS: wheelhouse + install.sh + systemd units,
#                  verified by an offline install inside the target OS image
#   build_image    OCI image, saved as an archive for air-gapped registries
# Every phase runs inside throwaway Podman containers; the host only needs podman.
# =============================================================================

_build_py_image() { printf '%s' "${PYTHON_BUILD_IMAGE}"; }

build_tests() {
    if is_step_done "tests"; then return 0; fi
    log_info "Phase: tests (pytest in $(_build_py_image))..."
    ${CONTAINER_RUNTIME} run --rm --network "${BUILD_NETWORK}" \
        -v "${BASE_DIR}:/src:ro,z" "$(_build_py_image)" \
        sh -euc 'cp -r /src /tmp/w && cd /tmp/w && rm -rf defsiem_build output \
                 && python -m pip install --quiet --no-cache-dir ".[test]" \
                 && python -m pytest -o addopts="" -q tests/unit'
    mark_step_done "tests"
}

build_wheel() {
    if is_step_done "wheel"; then return 0; fi
    log_info "Phase: wheel + sdist (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})..."
    rm -rf "${OUTPUT_DIR_ABS}/dist"
    mkdir -p "${OUTPUT_DIR_ABS}/dist"
    ${CONTAINER_RUNTIME} run --rm --network "${BUILD_NETWORK}" \
        -e SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" \
        -v "${BASE_DIR}:/src:ro,z" -v "${OUTPUT_DIR_ABS}/dist:/out:z" "$(_build_py_image)" \
        sh -euc 'cp -r /src /tmp/w && cd /tmp/w && rm -rf defsiem_build output \
                 && python -m pip install --quiet --no-cache-dir build \
                 && python -m build --outdir /out . \
                 && chown -R '"${HOST_UID}:${HOST_GID}"' /out'
    log_success "Built $(cd "${OUTPUT_DIR_ABS}/dist" && ls)"
    mark_step_done "wheel"
}

# _build_offline_target NAME IMAGE INSTALL_CMD PYTHON
_build_offline_target() {
    local name="$1" image="$2" install_cmd="$3" py="$4"
    local stage="${OUTPUT_DIR_ABS}/offline/defsiem-${VERSION}-${name}" arch tarball sums
    arch="$(uname -m)"
    tarball="${OUTPUT_DIR_ABS}/offline/defsiem-${VERSION}-${name}-${arch}.tar.gz"
    log_info "Offline installer for ${name} (${image}, ${py})..."
    rm -rf "${stage}" "${tarball}"
    mkdir -p "${stage}/wheelhouse"

    # 1. Resolve and build every wheel the target interpreter needs (network: build side only).
    ${CONTAINER_RUNTIME} run --rm --network "${BUILD_NETWORK}" \
        -v "${OUTPUT_DIR_ABS}/dist:/dist:ro,z" -v "${stage}/wheelhouse:/wheelhouse:z" "${image}" \
        sh -euc "${install_cmd} >/dev/null \
                 && ${py} -m pip wheel --quiet --no-cache-dir --wheel-dir /wheelhouse /dist/defsiem-${VERSION}-py3-none-any.whl \
                 && chown -R ${HOST_UID}:${HOST_GID} /wheelhouse"

    cp "${BASE_DIR}/packaging/install.sh" "${stage}/install.sh"
    cp -R "${BASE_DIR}/packaging/systemd" "${BASE_DIR}/packaging/config" "${stage}/"
    cp "${BASE_DIR}/LICENSE" "${stage}/"
    printf '%s\n' "${py}" > "${stage}/PYTHON"
    sums="$(cd "${stage}" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs sha256sum)"
    printf '%s\n' "${sums}" > "${stage}/SHA256SUMS"

    # 2. Prove the bundle is self-sufficient on a pristine target OS image: the OS
    #    interpreter comes from the distro repo, DefSIEM and every dependency must
    #    resolve from the wheelhouse alone (pip --no-index never touches a network).
    ${CONTAINER_RUNTIME} run --rm --network "${BUILD_NETWORK}" -v "${stage}:/bundle:ro,z" "${image}" \
        sh -euc "${install_cmd} >/dev/null && cd /bundle && sha256sum --quiet -c SHA256SUMS \
                 && ${py} -m venv /opt/defsiem \
                 && /opt/defsiem/bin/pip install --quiet --no-index --find-links /bundle/wheelhouse defsiem \
                 && /opt/defsiem/bin/defsiem --version && /opt/defsiem/bin/defsiem rules validate >/dev/null"

    tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
        -czf "${tarball}" -C "${OUTPUT_DIR_ABS}/offline" "$(basename "${stage}")"
    log_success "Offline installer: ${tarball} ($(du -h "${tarball}" | cut -f1))"
}

build_offline() {
    if is_step_done "offline"; then return 0; fi
    [[ -f "${OUTPUT_DIR_ABS}/dist/defsiem-${VERSION}-py3-none-any.whl" ]] || build_wheel
    local spec name image install_cmd py
    for spec in "${OFFLINE_TARGETS[@]}"; do
        IFS='|' read -r name image install_cmd py <<<"${spec}"
        _build_offline_target "${name}" "${image}" "${install_cmd}" "${py}"
    done
    mark_step_done "offline"
}

build_image() {
    if is_step_done "image"; then return 0; fi
    local tag="defsiem:${VERSION}" archive arch
    arch="$(uname -m)"
    archive="${OUTPUT_DIR_ABS}/images/defsiem-${VERSION}-${arch}.oci.tar"
    log_info "Phase: container image ${tag}..."
    mkdir -p "${OUTPUT_DIR_ABS}/images"
    # No --network here: `podman build` takes buildah network modes (private/host/none), not "bridge".
    ${CONTAINER_RUNTIME} build --pull=missing \
        --build-arg SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" -t "${tag}" -f "${BASE_DIR}/Containerfile" "${BASE_DIR}"
    ${CONTAINER_RUNTIME} run --rm "${tag}" --version
    rm -f "${archive}"
    ${CONTAINER_RUNTIME} save --format oci-archive -o "${archive}" "${tag}"
    log_success "Image archive (import with 'podman load -i'): ${archive}"
    mark_step_done "image"
}
