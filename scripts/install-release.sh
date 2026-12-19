#!/usr/bin/env bash
# Download and install the latest published TIXSEC release on Linux.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Tibrahi/tixsec/main/scripts/install-release.sh | sudo bash
#
# Optional environment variables:
#   TIXSEC_RELEASE_URL  Override the release asset base URL
#                       (default: https://github.com/Tibrahi/tixsec/releases/latest/download)
#   TIXSEC_ARCHIVE      Install from an already-downloaded release archive
#   TIXSEC_ARCHIVE_SHA256  Checksum file for TIXSEC_ARCHIVE
set -euo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    printf 'TIXSEC installation requires administrator privileges.\n' >&2
    printf 'Run: curl -fsSL https://raw.githubusercontent.com/Tibrahi/tixsec/main/scripts/install-release.sh | sudo bash\n' >&2
    exit 1
fi

HOST_OS="$(uname -s 2>/dev/null || printf 'unknown')"
if [[ "$HOST_OS" != "Linux" ]]; then
    case "$HOST_OS" in
        Darwin)
            printf 'This shell release installer targets Linux. On macOS, use scripts/install-macos.sh with a built macOS binary.\n' >&2
            ;;
        MINGW*|MSYS*|CYGWIN*|Windows_NT)
            printf 'This shell release installer targets Linux. On Windows, run scripts/install-windows.ps1 from an elevated PowerShell.\n' >&2
            ;;
        *)
            printf 'Unsupported operating system for this shell release installer: %s\n' "$HOST_OS" >&2
            printf 'Use the platform installer for your operating system from the TIXSEC repository.\n' >&2
            ;;
    esac
    exit 1
fi

BASE_URL="${TIXSEC_RELEASE_URL:-https://github.com/Tibrahi/tixsec/releases/latest/download}"
BASE_URL="${BASE_URL%/}"

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *)
        printf 'Unsupported architecture: %s\n' "$ARCH" >&2
        exit 1
        ;;
esac

ASSET="tixsec-linux-${ARCH}.tar"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/tixsec-install.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

fetch() {
    local url="$1"
    local output="$2"
    if command -v curl >/dev/null 2>&1; then
        if [[ "$url" == https://* ]]; then
            curl -fsSL --retry 3 --retry-delay 2 --proto '=https' --tlsv1.2 -o "$output" "$url"
        else
            curl -fsSL --retry 3 --retry-delay 2 -o "$output" "$url"
        fi
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$output" "$url"
    else
        printf 'curl or wget is required to download TIXSEC.\n' >&2
        return 1
    fi
}

verify_sha256() {
    local archive="$1"
    local checksum_file="$2"
    local expected actual
    expected="$(awk 'NR == 1 { print tolower($1) }' "$checksum_file")"
    if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
        printf 'The checksum file is invalid: %s\n' "$checksum_file" >&2
        return 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive" | awk '{ print tolower($1) }')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive" | awk '{ print tolower($1) }')"
    else
        printf 'sha256sum or shasum is required to verify the release.\n' >&2
        return 1
    fi
    if [[ "$actual" != "$expected" ]]; then
        printf 'SHA-256 verification failed for %s\n' "$archive" >&2
        printf 'Expected: %s\n' "$expected" >&2
        printf 'Actual:   %s\n' "$actual" >&2
        return 1
    fi
}

fetch_release_file() {
    local name="$1"
    local url="${BASE_URL}/${name}"
    local output="${WORK}/${name}"
    if ! fetch "$url" "$output"; then
        printf '\nFailed to download %s\n' "$url" >&2
        printf 'TIXSEC could not find the release asset. Check that:\n' >&2
        printf '  1. The repository hosting the release is public and reachable.\n' >&2
        printf '  2. A release has been published with %s and %s.\n' "$ASSET" "${ASSET}.sha256" >&2
        printf '  3. TIXSEC_RELEASE_URL points to the correct release asset base URL.\n' >&2
        exit 1
    fi
}

ARCHIVE_SOURCE="${TIXSEC_ARCHIVE:-}"
ARCHIVE_CHECKSUM="${TIXSEC_ARCHIVE_SHA256:-}"
if [[ -n "$ARCHIVE_SOURCE" ]]; then
    if [[ ! -f "$ARCHIVE_SOURCE" ]]; then
        printf 'Saved release archive not found: %s\n' "$ARCHIVE_SOURCE" >&2
        exit 1
    fi
    printf 'Using saved release archive %s...\n' "$ARCHIVE_SOURCE"
    cp "$ARCHIVE_SOURCE" "${WORK}/${ASSET}"
    if [[ -n "$ARCHIVE_CHECKSUM" ]]; then
        if [[ ! -f "$ARCHIVE_CHECKSUM" ]]; then
            printf 'Saved checksum file not found: %s\n' "$ARCHIVE_CHECKSUM" >&2
            exit 1
        fi
        cp "$ARCHIVE_CHECKSUM" "${WORK}/${ASSET}.sha256"
    elif [[ -f "${ARCHIVE_SOURCE}.sha256" ]]; then
        cp "${ARCHIVE_SOURCE}.sha256" "${WORK}/${ASSET}.sha256"
    else
        printf 'Downloading checksum for the saved archive...\n'
        if ! fetch "${BASE_URL}/${ASSET}.sha256" "${WORK}/${ASSET}.sha256"; then
            printf 'A checksum file is required. Save %s.sha256 beside the archive or set TIXSEC_ARCHIVE_SHA256.\n' "$ARCHIVE_SOURCE" >&2
            exit 1
        fi
    fi
else
    printf 'Downloading %s...\n' "$ASSET"
    fetch_release_file "${ASSET}"
    fetch_release_file "${ASSET}.sha256"
fi

printf 'Verifying SHA-256 checksum...\n'
verify_sha256 "${WORK}/${ASSET}" "${WORK}/${ASSET}.sha256"

printf 'Extracting TIXSEC...\n'
if ! tar --no-same-owner -xf "${WORK}/${ASSET}" -C "${WORK}" tixsec; then
    printf 'Failed to extract tixsec from %s.\n' "$ASSET" >&2
    exit 1
fi
if [[ ! -f "${WORK}/tixsec" || -L "${WORK}/tixsec" ]]; then
    printf 'The release archive does not contain a regular tixsec binary.\n' >&2
    exit 1
fi
chmod 755 "${WORK}/tixsec"

if ! "${WORK}/tixsec" --version >/dev/null 2>&1; then
    printf 'The downloaded TIXSEC binary could not be executed from %s.\n' "$WORK" >&2
    printf 'Set TMPDIR to an executable directory and retry.\n' >&2
    exit 1
fi

printf 'Installing TIXSEC system-wide...\n'
"${WORK}/tixsec" install

if [[ ! -x /usr/local/bin/tixsec ]]; then
    printf 'Installation reported success, but /usr/local/bin/tixsec is missing or not executable.\n' >&2
    exit 1
fi

printf '\nTIXSEC is installed. Next steps:\n'
printf '  hash -r\n'
printf '  tixsec status\n'
printf '  tixsec gui\n'
printf '  sudo /usr/local/bin/tixsec update\n'
