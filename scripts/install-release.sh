#!/usr/bin/env bash
# Download and install the latest published TIXSEC release on Linux.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Tibrahi/tixsec/main/scripts/install-release.sh | sudo bash
#
# Optional environment variables:
#   TIXSEC_RELEASE_URL  Override the release asset base URL
#                       (default: https://github.com/Tibrahi/tixsec/releases/latest/download)
set -euo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    printf 'TIXSEC installation requires administrator privileges.\n' >&2
    printf 'Run: curl -fsSL https://raw.githubusercontent.com/Tibrahi/tixsec/main/scripts/install-release.sh | sudo bash\n' >&2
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

printf 'Downloading %s...\n' "$ASSET"
fetch_release_file "${ASSET}"
fetch_release_file "${ASSET}.sha256"

printf 'Verifying SHA-256 checksum...\n'
(
    cd "$WORK"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "${ASSET}.sha256"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -c "${ASSET}.sha256"
    else
        printf 'sha256sum or shasum is required to verify the release.\n' >&2
        exit 1
    fi
)

printf 'Extracting TIXSEC...\n'
tar --no-same-owner -xf "${WORK}/${ASSET}" -C "${WORK}" tixsec
chmod 755 "${WORK}/tixsec"

if ! "${WORK}/tixsec" --version >/dev/null 2>&1; then
    printf 'The downloaded TIXSEC binary could not be executed from %s.\n' "$WORK" >&2
    printf 'Set TMPDIR to an executable directory and retry.\n' >&2
    exit 1
fi

printf 'Installing TIXSEC system-wide...\n'
"${WORK}/tixsec" install

printf '\nTIXSEC is installed. Next steps:\n'
printf '  tixsec status\n'
printf '  tixsec gui\n'
printf '  sudo tixsec update\n'
