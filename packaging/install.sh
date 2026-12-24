#!/usr/bin/env bash
# =============================================================================
# DefSIEM offline installer - runs on the target host with NO network access.
#   sudo ./install.sh --role server|agent [--python /usr/bin/python3.11] [--prefix /opt/defsiem]
#   sudo ./install.sh --uninstall
# Verifies the bundle checksums, installs into a private virtualenv from the
# bundled wheelhouse (pip --no-index), creates the 'defsiem' service account,
# directories, configuration (never overwritten) and a hardened systemd unit.
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROLE=""
PREFIX="/opt/defsiem"
PYTHON=""
UNINSTALL=0

die() { echo "ERROR: $*" >&2; exit 1; }
info() { echo "==> $*"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --role) ROLE="${2:-}"; shift 2 ;;
        --prefix) PREFIX="${2:-}"; shift 2 ;;
        --python) PYTHON="${2:-}"; shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) sed -n '3,9p' "$0"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ ${EUID} -eq 0 ]] || die "run as root"

if (( UNINSTALL )); then
    for unit in defsiem-server defsiem-agent; do
        systemctl disable --now "${unit}.service" 2>/dev/null || true
        rm -f "/etc/systemd/system/${unit}.service"
    done
    systemctl daemon-reload || true
    rm -rf "${PREFIX}" /usr/local/bin/defsiem
    info "Removed ${PREFIX} and units. Data (/var/lib/defsiem*, /var/defsiem) and /etc/defsiem were kept."
    exit 0
fi

[[ "${ROLE}" == "server" || "${ROLE}" == "agent" ]] || die "--role server|agent is required"

info "Verifying bundle integrity"
(cd "${HERE}" && sha256sum --quiet -c SHA256SUMS) || die "checksum verification failed - bundle is corrupt or tampered"

if [[ -z "${PYTHON}" ]]; then
    PYTHON="$(cat "${HERE}/PYTHON" 2>/dev/null || echo python3)"
fi
command -v "${PYTHON}" >/dev/null || die "${PYTHON} not found (install it from your offline OS repository)"
"${PYTHON}" -c 'import sys, venv; sys.exit(sys.version_info < (3, 9))' \
    || die "${PYTHON} must be Python >= 3.9 with the venv module"

info "Creating service account"
getent group defsiem >/dev/null || groupadd --system defsiem
getent passwd defsiem >/dev/null || useradd --system --gid defsiem --home-dir /var/lib/defsiem \
    --shell /usr/sbin/nologin --comment "DefSIEM" defsiem

info "Installing into ${PREFIX} (offline)"
"${PYTHON}" -m venv --clear "${PREFIX}"
"${PREFIX}/bin/pip" install --no-index --find-links "${HERE}/wheelhouse" --no-cache-dir --quiet defsiem
ln -sf "${PREFIX}/bin/defsiem" /usr/local/bin/defsiem
"${PREFIX}/bin/defsiem" --version

install -d -o root -g defsiem -m 0750 /etc/defsiem
if [[ "${ROLE}" == "server" ]]; then
    install -d -o defsiem -g defsiem -m 0700 /var/lib/defsiem
    install -d -o defsiem -g defsiem -m 0750 /var/defsiem/logs /var/defsiem/logs/alerts /var/defsiem/logs/events
else
    install -d -o defsiem -g defsiem -m 0700 /var/lib/defsiem-agent
fi
if [[ ! -f "/etc/defsiem/${ROLE}.yml" ]]; then
    install -o root -g defsiem -m 0640 "${HERE}/config/${ROLE}.yml" "/etc/defsiem/${ROLE}.yml"
    info "Installed /etc/defsiem/${ROLE}.yml - edit it before starting"
else
    info "Keeping existing /etc/defsiem/${ROLE}.yml"
fi
install -o root -g root -m 0644 "${HERE}/systemd/defsiem-${ROLE}.service" "/etc/systemd/system/defsiem-${ROLE}.service"
systemctl daemon-reload

if [[ "${ROLE}" == "server" ]]; then
    cat <<NEXT
Next steps:
  1. Edit /etc/defsiem/server.yml (server_sans, outputs, bundle trust key).
  2. Put DEFSIEM_ADMIN_PASSWORD=<strong password> in /etc/defsiem/server.env (chmod 600).
  3. systemctl enable --now defsiem-server
  4. Copy /var/lib/defsiem/pki/ca.pem to agents; create tokens with:
       sudo -u defsiem defsiem server token -c /etc/defsiem/server.yml --uses 50 --ttl-hours 72
NEXT
else
    cat <<NEXT
Next steps:
  1. Edit /etc/defsiem/agent.yml (server address) and copy the server CA to /etc/defsiem/ca.pem.
  2. Enroll: sudo -u defsiem env DEFSIEM_ENROLLMENT_TOKEN=<token> defsiem agent enroll -c /etc/defsiem/agent.yml
  3. systemctl enable --now defsiem-agent
NEXT
fi
