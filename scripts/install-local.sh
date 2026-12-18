#!/usr/bin/env bash
# Install TIXSEC for the current user without root.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cargo build --release
INSTALL_DIR="${HOME}/.local/bin"
mkdir -p "$INSTALL_DIR"
cp target/release/tixsec "$INSTALL_DIR/.tixsec.new"
chmod 755 "$INSTALL_DIR/.tixsec.new"
mv -f "$INSTALL_DIR/.tixsec.new" "$INSTALL_DIR/tixsec"

printf 'Installed TIXSEC to %s/tixsec\n' "$INSTALL_DIR"
printf 'Next: tixsec setup\n'
