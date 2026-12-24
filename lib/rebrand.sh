#!/usr/bin/env bash
execute_rebrand() {
    targeted_rebrand() {
        local search="$1"
        local replace="$2"
        local target_dir="$3"
        find "${target_dir}" -type f \
            -not -path "*/src/external/*" \
            -not -path "*/.git/*" \
            \( -name "CMakeLists.txt" -o -name "Makefile*" -o -name "*.sh" -o -name "*.wxs" \
               -o -name "*.spec" -o -name "*.service" -o -name "control" -o -name "rules" \) \
            -exec sed -i "s|${search}|${replace}|g" {} +
    }

    # High-level script rebranding
    for DIR in "${BUILD_DIR_ABS}/defsiem-src" "${BUILD_DIR_ABS}/defsiem-packages"; do
        targeted_rebrand "wazuh-manager" "${BRAND_MGR_SERVICE}" "${DIR}"
        targeted_rebrand "wazuh-agent" "${BRAND_SERVICE_NAME}" "${DIR}"
        targeted_rebrand "Wazuh Agent" "${BRAND_NAME_PROPER} Agent" "${DIR}"
        targeted_rebrand "Wazuh Manager" "${BRAND_NAME_PROPER} Manager" "${DIR}"
        targeted_rebrand "/var/ossec" "${INSTALL_DIR}" "${DIR}"
        targeted_rebrand "/etc/ossec" "/etc/${INSTALL_DIR##*/}" "${DIR}"
    done

    # Deep C/C++ Rebranding (Paths only to protect JSON API signatures)
    log_info "Semantic C/C++ path replacement..."
    find "${BUILD_DIR_ABS}/defsiem-src" -type f \( -name "*.c" -o -name "*.h" \) \
        -not -path "*/src/external/*" \
        -exec sed -i "s|\"/var/ossec|\"${INSTALL_DIR}|g; s|\"/etc/ossec|\"/etc/${INSTALL_DIR##*/}|g" {} +

    # SELinux Policy Rebrand
    log_info "Renaming SELinux Policy files..."
    find "${BUILD_DIR_ABS}/defsiem-packages" -name "wazuh.te" -execdir mv {} "${BRAND_NAME}.te" \;
    find "${BUILD_DIR_ABS}/defsiem-packages" -name "wazuh.fc" -execdir mv {} "${BRAND_NAME}.fc" \;
    find "${BUILD_DIR_ABS}/defsiem-packages" -name "${BRAND_NAME}.*" -exec sed -i "s|ossec_|defsiem_|g; s|/var/ossec|${INSTALL_DIR}|g; s|/etc/ossec|/etc/${INSTALL_DIR##*/}|g" {} +

    # Rename Debian package directories
    log_info "Renaming Debian packaging directories..."
    if [[ -d "${BUILD_DIR_ABS}/defsiem-packages/debs/SPECS/wazuh-agent" ]]; then
        mv "${BUILD_DIR_ABS}/defsiem-packages/debs/SPECS/wazuh-agent" "${BUILD_DIR_ABS}/defsiem-packages/debs/SPECS/${BRAND_SERVICE_NAME}"
    fi
    if [[ -d "${BUILD_DIR_ABS}/defsiem-packages/debs/SPECS/wazuh-manager" ]]; then
        mv "${BUILD_DIR_ABS}/defsiem-packages/debs/SPECS/wazuh-manager" "${BUILD_DIR_ABS}/defsiem-packages/debs/SPECS/${BRAND_MGR_SERVICE}"
    fi

    # RPM Hardening & Obsoletes
    SPEC_DIR="${BUILD_DIR_ABS}/defsiem-packages/rpms/SPECS"
    for target in "manager" "agent"; do
        OLD_SPEC="${SPEC_DIR}/wazuh-${target}.spec"
        NEW_SPEC="${SPEC_DIR}/defsiem-${target}.spec"
        if [[ -f "${OLD_SPEC}" ]]; then
            mv "${OLD_SPEC}" "${NEW_SPEC}"
            sed -i "s/^Name:.*/Name: defsiem-${target}/g" "${NEW_SPEC}"
            sed -i "/^Name:/a Provides: wazuh-${target} = %{version}\nObsoletes: wazuh-${target} < %{version}" "${NEW_SPEC}"
            sed -i "s/ ossec / defsiem /g" "${NEW_SPEC}"
        fi
    done

    # Systemd Security Hardening
    HARDENING_OPTS="ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nNoNewPrivileges=yes\nProtectControlGroups=yes\nProtectKernelModules=yes\nRestrictRealtime=yes"
    find "${BUILD_DIR_ABS}/defsiem-src" -name "*.service" -exec sed -i "/\[Service\]/a ${HARDENING_OPTS}" {} +

    # Windows WiX Customization
    WIX_FILE="${BUILD_DIR_ABS}/defsiem-src/src/win32/wazuh-installer.wxs"
    if [[ -f "${WIX_FILE}" ]]; then
        NEW_PROD_CODE=$(uuidgen -r | tr '[:lower:]' '[:upper:]')
        sed -i -E "s/ProductCode=\"[A-F0-9\-]+\"/ProductCode=\"${NEW_PROD_CODE}\"/" "${WIX_FILE}"
        # Stable UpgradeCode for MSI semantics
        sed -i -E "s/UpgradeCode=\"[A-F0-9\-]+\"/UpgradeCode=\"A1B2C3D4-E5F6-47A8-B9C0-123456789ABC\"/" "${WIX_FILE}"
        sed -i "s/Name=\"Wazuh\"/Name=\"${BRAND_NAME_PROPER}\"/g" "${WIX_FILE}"
        sed -i "s/Name=\"WazuhSvc\"/Name=\"${BRAND_NAME_PROPER}Svc\"/g" "${WIX_FILE}"
        mv "${WIX_FILE}" "${BUILD_DIR_ABS}/defsiem-src/src/win32/${BRAND_NAME}-installer.wxs"
    fi
}
