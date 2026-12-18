#!/usr/bin/env bash
# TIXSEC macOS installer (run with sudo).
# Requires no Rust, Git, package manager, database, or separate runtime.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Run with administrator permission: sudo ./scripts/install-macos.sh [path-to-tixsec]" >&2
    exit 1
fi

SOURCE="${1:-${TIXSEC_BINARY:-$(cd "$(dirname "$0")/.." && pwd)/target/release/tixsec}}"
if [[ ! -x "$SOURCE" ]]; then
    echo "TIXSEC binary not found or not executable: $SOURCE" >&2
    exit 1
fi

install -d -m 0755 /usr/local/sbin
install -m 0755 "$SOURCE" /usr/local/sbin/tixsec
install -d -m 0700 /var/lib/tixsec
/usr/local/sbin/tixsec install
echo "TIXSEC installed. Check status with: tixsec status"
