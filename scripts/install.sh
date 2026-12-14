#!/usr/bin/env bash
set -euo pipefail

# Standalone MLBan installer (requires NO Julia installation on target host).
# Usage:
#   sudo ./install.sh [--prefix /opt/mlban] [--bin-dir /usr/local/bin] \
#                     [--config-dir /etc/mlban] [--data-dir /var/lib/mlban] \
#                     [--with-fail2ban] [--with-systemd]

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PREFIX="/opt/mlban"
BIN_DIR="/usr/local/bin"
CONFIG_DIR="/etc/mlban"
DATA_DIR="/var/lib/mlban"
WITH_FAIL2BAN=0
WITH_SYSTEMD=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)      PREFIX="$2"; shift 2 ;;
        --bin-dir)     BIN_DIR="$2"; shift 2 ;;
        --config-dir)  CONFIG_DIR="$2"; shift 2 ;;
        --data-dir)    DATA_DIR="$2"; shift 2 ;;
        --with-fail2ban) WITH_FAIL2BAN=1; shift ;;
        --with-systemd)  WITH_SYSTEMD=1; shift ;;
        -h|--help)
            sed -n '3,8p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

# Locate standalone app bundle (release tarball root or repo build/mlban_app)
if [[ -x "${SCRIPT_DIR}/bin/mlband" && -d "${SCRIPT_DIR}/lib" ]]; then
    BUNDLE_DIR="${SCRIPT_DIR}"
    CONFIG_SRC="${SCRIPT_DIR}/config"
elif [[ -x "${SCRIPT_DIR}/../build/mlban_app/bin/mlband" ]]; then
    BUNDLE_DIR="$(cd "${SCRIPT_DIR}/../build/mlban_app" && pwd)"
    CONFIG_SRC="$(cd "${SCRIPT_DIR}/../config" && pwd)"
else
    echo "ERROR: Compiled standalone bundle (bin/mlband + lib/) not found." >&2
    echo "Download a release tarball or build one first with docker/Dockerfile.build." >&2
    exit 1
fi

echo "==> Installing MLBan standalone binaries into ${PREFIX}"
mkdir -p "${PREFIX}" "${BIN_DIR}" "${CONFIG_DIR}" "${DATA_DIR}/models"

# Atomic-ish replacement of runtime dirs while preserving unrelated files
rm -rf "${PREFIX}/bin" "${PREFIX}/lib" "${PREFIX}/share" "${PREFIX}/artifacts"
cp -a "${BUNDLE_DIR}/bin" "${PREFIX}/"
cp -a "${BUNDLE_DIR}/lib" "${PREFIX}/"
[[ -d "${BUNDLE_DIR}/share" ]] && cp -a "${BUNDLE_DIR}/share" "${PREFIX}/"
[[ -d "${BUNDLE_DIR}/artifacts" ]] && cp -a "${BUNDLE_DIR}/artifacts" "${PREFIX}/"
[[ -d "${CONFIG_SRC}" ]] && cp -a "${CONFIG_SRC}" "${PREFIX}/"

chmod 755 "${PREFIX}/bin/mlban" "${PREFIX}/bin/mlband"
ln -sf "${PREFIX}/bin/mlban" "${BIN_DIR}/mlban"
ln -sf "${PREFIX}/bin/mlband" "${BIN_DIR}/mlband"

if [[ -f "${CONFIG_SRC}/mlban.toml" && ! -f "${CONFIG_DIR}/mlban.toml" ]]; then
    cp "${CONFIG_SRC}/mlban.toml" "${CONFIG_DIR}/mlban.toml"
    echo "==> Installed default config at ${CONFIG_DIR}/mlban.toml"
else
    echo "==> Preserving existing ${CONFIG_DIR}/mlban.toml"
fi

if [[ "${WITH_FAIL2BAN}" -eq 1 && -d "${CONFIG_SRC}/fail2ban" ]]; then
    mkdir -p /etc/fail2ban/action.d /etc/fail2ban/jail.d
    cp "${CONFIG_SRC}/fail2ban/action.d/mlban-hook.conf" /etc/fail2ban/action.d/mlban-hook.conf
    cp "${CONFIG_SRC}/fail2ban/jail.d/mlban.local" /etc/fail2ban/jail.d/mlban.local
    echo "==> Installed fail2ban hook & jails (reload with: fail2ban-client reload)"
fi

if [[ "${WITH_SYSTEMD}" -eq 1 && -f "${CONFIG_SRC}/systemd/mlband.service" ]]; then
    cp "${CONFIG_SRC}/systemd/mlband.service" /etc/systemd/system/mlband.service
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
    fi
    echo "==> Installed systemd unit (start with: systemctl enable --now mlband)"
fi

echo "==> MLBan installed successfully:"
echo "    CLI:    ${BIN_DIR}/mlban -> ${PREFIX}/bin/mlban"
echo "    Daemon: ${BIN_DIR}/mlband -> ${PREFIX}/bin/mlband"
echo "    Config: ${CONFIG_DIR}/mlban.toml"

