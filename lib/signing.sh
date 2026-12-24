#!/usr/bin/env bash
sign_artifacts() {
    if is_step_done "signing"; then return; fi
    log_info "Generating SLSA Provenance and Signing Artifacts..."
    
    # TODO: GPG and Authenticode signing commands are currently stubs.
    # They must be implemented with secure key ingestion before SIGN_ARTIFACTS=1 is trustworthy.
    
    # 1. RPM GPG Signing Stub
    # rpm --addsign ${OUTPUT_DIR_ABS}/rpms/**/*.rpm
    
    # 2. Windows EV Code Signing Stub (osslsigncode)
    # osslsigncode sign -pkcs12 "${WINDOWS_CERT_PATH}" -pass "${WINDOWS_CERT_PASS}" -n "DefSIEM" -in "${OUTPUT_DIR_ABS}/windows/${BRAND_SERVICE_NAME}-${VERSION}.msi" -out "${OUTPUT_DIR_ABS}/windows/${BRAND_SERVICE_NAME}-${VERSION}-signed.msi"
    
    # Generate SLSA subject array dynamically from built artifacts
    local subjects_json="["
    while IFS= read -r -d '' pkg; do
        local filename
        filename=$(basename "$pkg")
        local digest
        digest=$(sha256sum "$pkg" | awk '{print $1}')
        subjects_json+="{\"name\": \"${filename}\", \"digest\": {\"sha256\": \"${digest}\"}},"
    done < <(find "${OUTPUT_DIR_ABS}" \( -name "*.rpm" -o -name "*.deb" -o -name "*.msi" \) -type f -print0)
    
    subjects_json="${subjects_json%,}]"
    [[ "${subjects_json}" == "]" ]] && subjects_json="[]"

    # 3. Generate SLSA Provenance (in-toto statement)
    cat << EOF > "${OUTPUT_DIR_ABS}/provenance/slsa-provenance.json"
{
  "_type": "https://in-toto.io/Statement/v0.1",
  "subject": ${subjects_json},
  "predicateType": "https://slsa.dev/provenance/v0.2",
  "predicate": {
    "builder": { "id": "https://gitlab.com/defsiem/builder" },
    "buildType": "https://defsiem.com/build/v1",
    "invocation": {
      "configSource": {
        "uri": "${WAZUH_REPO}",
        "digest": { "sha1": "${SRC_COMMIT}" }
      }
    }
  }
}
EOF
    mark_step_done "signing"
}
