#!/usr/bin/env bash
# Install TIXSEC from a prebuilt release archive without Rust.
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'Usage: %s /path/to/tixsec-linux-x86_64.tar\n' "$0" >&2
    exit 1
fi

ARCHIVE="$1"
if [[ ! -f "$ARCHIVE" ]]; then
    printf 'Release archive not found: %s\n' "$ARCHIVE" >&2
    exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/tixsec-prebuilt.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

if [[ -f "${ARCHIVE}.sha256" ]]; then
    if command -v sha256sum >/dev/null 2>&1; then
        expected="$(awk 'NR == 1 { print tolower($1) }' "${ARCHIVE}.sha256")"
        actual="$(sha256sum "$ARCHIVE" | awk '{ print tolower($1) }')"
    elif command -v shasum >/dev/null 2>&1; then
        expected="$(awk 'NR == 1 { print tolower($1) }' "${ARCHIVE}.sha256")"
        actual="$(shasum -a 256 "$ARCHIVE" | awk '{ print tolower($1) }')"
    else
        printf 'sha256sum or shasum is required to verify the release.\n' >&2
        exit 1
    fi
    if [[ ! "$expected" =~ ^[0-9a-f]{64}$ || "$actual" != "$expected" ]]; then
        printf 'SHA-256 verification failed for %s\n' "$ARCHIVE" >&2
        exit 1
    fi
fi

if ! tar --no-same-owner -xf "$ARCHIVE" -C "$WORK" tixsec; then
    printf 'Failed to extract tixsec from %s.\n' "$ARCHIVE" >&2
    exit 1
fi
if [[ ! -f "$WORK/tixsec" || -L "$WORK/tixsec" ]]; then
    printf 'The archive does not contain an executable tixsec binary.\n' >&2
    exit 1
fi
chmod 755 "$WORK/tixsec"

if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    "$WORK/tixsec" install
    printf 'TIXSEC installed system-wide. Run: hash -r && tixsec status\n'
    exit 0
fi

INSTALL_DIR="${HOME}/.local/bin"
mkdir -p "$INSTALL_DIR"
cp "$WORK/tixsec" "$INSTALL_DIR/.tixsec.new"
chmod 755 "$INSTALL_DIR/.tixsec.new"
mv -f "$INSTALL_DIR/.tixsec.new" "$INSTALL_DIR/tixsec"

printf 'Installed TIXSEC to %s/tixsec\n' "$INSTALL_DIR"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) printf 'Add %s to PATH before running tixsec.\n' "$INSTALL_DIR" ;;
esac
printf 'Next: hash -r && tixsec setup\n'
