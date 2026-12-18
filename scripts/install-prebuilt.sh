#!/usr/bin/env bash
# Install TIXSEC from a prebuilt release archive without Rust.
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'Usage: %s /path/to/tixsec-0.1.0-linux-x86_64.tar\n' "$0" >&2
    exit 1
fi

ARCHIVE="$1"
if [[ ! -f "$ARCHIVE" ]]; then
    printf 'Release archive not found: %s\n' "$ARCHIVE" >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

tar -xf "$ARCHIVE" -C "$WORK" tixsec
if [[ ! -x "$WORK/tixsec" ]]; then
    printf 'The archive does not contain an executable tixsec binary.\n' >&2
    exit 1
fi

INSTALL_DIR="${HOME}/.local/bin"
mkdir -p "$INSTALL_DIR"
cp "$WORK/tixsec" "$INSTALL_DIR/.tixsec.new"
chmod 755 "$INSTALL_DIR/.tixsec.new"
mv -f "$INSTALL_DIR/.tixsec.new" "$INSTALL_DIR/tixsec"

printf 'Installed TIXSEC to %s/tixsec\n' "$INSTALL_DIR"
printf 'Next: tixsec setup\n'
