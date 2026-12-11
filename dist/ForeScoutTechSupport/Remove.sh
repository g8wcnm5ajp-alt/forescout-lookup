#!/bin/bash
#
# Remove.sh -- uninstalls the Forescout Tech Support Collector from
# this Enterprise Manager. Run this ON the EM, as root, from inside
# the same directory Deploy.sh was run from.
#
# By default this leaves ./data, ./keys, and ./certs in place (so a
# later re-Deploy.sh doesn't lose history/regenerate keys unnecessarily
# and doesn't need a fresh SSH key re-registered). Pass --purge to also
# remove those.
#
# Usage: sudo ./Remove.sh [--purge]
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTAINER_NAME="forescout-tech-support-collector"
NETWORK_NAME="TechSupportBridge"
FW_HOOK_NAME="ForeScoutTechSupportHelper"
HTTPS_PORT=8443
KEY_COMMENT="forescout-tech-support-collector-em"
AUTHORIZED_KEYS="/root/.ssh/authorized_keys"
WEBAPP_QUERY_WRAPPER="/root/scripts/webapp-query/webapp-query.py"

PURGE=0
if [ "${1:-}" = "--purge" ]; then
    PURGE=1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "Must be run as root." >&2
    exit 1
fi

echo "=== 1. Closing the firewall port (fstool fw delhook) ==="
if command -v fstool >/dev/null 2>&1; then
    fstool fw delhook "$FW_HOOK_NAME" 2>/dev/null || echo "(hook '$FW_HOOK_NAME' was not registered -- nothing to remove)"
    if iptables -L INPUT -n 2>/dev/null | grep -q "dpt:${HTTPS_PORT}"; then
        echo "WARNING: a rule for port $HTTPS_PORT still shows in iptables -- check by hand." >&2
    else
        echo "Confirmed: no active rule for port $HTTPS_PORT"
    fi
else
    echo "fstool not found -- skipping firewall cleanup (not running on an EM?)" >&2
fi

echo
echo "=== 2. Removing the container ==="
if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$CONTAINER_NAME"; then
    docker rm -f "$CONTAINER_NAME" >/dev/null
    echo "Removed container $CONTAINER_NAME"
else
    echo "Container $CONTAINER_NAME not found -- skipped"
fi

echo
echo "=== 3. Removing the docker network ==="
if docker network inspect "$NETWORK_NAME" >/dev/null 2>&1; then
    docker network rm "$NETWORK_NAME" >/dev/null 2>&1 \
        && echo "Removed docker network $NETWORK_NAME" \
        || echo "WARNING: could not remove network $NETWORK_NAME (still in use by something else?)" >&2
else
    echo "Docker network $NETWORK_NAME not found -- skipped"
fi

echo
echo "=== 4. Removing the registered SSH key ==="
if [ -f "$AUTHORIZED_KEYS" ] && grep -q "$KEY_COMMENT" "$AUTHORIZED_KEYS"; then
    TMP="${AUTHORIZED_KEYS}.tmp"
    grep -v "$KEY_COMMENT" "$AUTHORIZED_KEYS" > "$TMP"
    mv "$TMP" "$AUTHORIZED_KEYS"
    chmod 600 "$AUTHORIZED_KEYS"
    echo "Removed the ${KEY_COMMENT} entry from $AUTHORIZED_KEYS"
else
    echo "No matching entry found in $AUTHORIZED_KEYS -- skipped"
fi

if [ "$PURGE" -eq 1 ]; then
    echo
    echo "=== 5. --purge: removing keys/, certs/, data/, and the installed wrapper ==="
    rm -rf "${DIR}/keys" "${DIR}/certs" "${DIR}/data"
    if [ -f "$WEBAPP_QUERY_WRAPPER" ]; then
        rm -f "$WEBAPP_QUERY_WRAPPER"
        echo "Removed $WEBAPP_QUERY_WRAPPER"
    fi
    # the wrapper's own scratch: per-host identity cache written by IP Lookup (v1.5.5)
    rm -rf "$(dirname "$WEBAPP_QUERY_WRAPPER")/alias-cache"
    # Scripts tab (v1.21.0): loaded packages, their run records and the trusted signer keys
    for d in packs pack-signers; do
        if [ -d "$(dirname "$WEBAPP_QUERY_WRAPPER")/$d" ]; then
            rm -rf "$(dirname "$WEBAPP_QUERY_WRAPPER")/$d"
            echo "Removed $(dirname "$WEBAPP_QUERY_WRAPPER")/$d"
        fi
    done
    # the bundled portable Python runtime Deploy.sh unpacks on an EM without python3 (v1.17.0)
    if [ -d "$(dirname "$WEBAPP_QUERY_WRAPPER")/python" ]; then
        rm -rf "$(dirname "$WEBAPP_QUERY_WRAPPER")/python"
        echo "Removed the bundled Python runtime from $(dirname "$WEBAPP_QUERY_WRAPPER")/python"
    fi
    echo "Removed ${DIR}/keys, ${DIR}/certs, ${DIR}/data"
else
    echo
    echo "Leaving ${DIR}/keys, ${DIR}/certs, ${DIR}/data, and $WEBAPP_QUERY_WRAPPER in place (pass --purge to remove those too)."
fi

echo
echo "Done."
