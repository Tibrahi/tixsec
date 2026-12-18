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
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fetch() {
    local url="$1"
    local output="$2"
    if command -v curl >/dev/null 2>&1; then
        if [[ "$url" == https://* ]]; then
            curl -fsSL --proto '=https' --tlsv1.2 -o "$output" "$url"
        else
            curl -fsSL -o "$output" "$url"
        fi
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$output" "$url"
    else
        printf 'curl or wget is required to download TIXSEC.\n' >&2
        exit 1
    fi
}

printf 'Downloading %s...\n' "$ASSET"
fetch "${BASE_URL}/${ASSET}" "${WORK}/${ASSET}"
fetch "${BASE_URL}/${ASSET}.sha256" "${WORK}/${ASSET}.sha256"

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
tar -xf "${WORK}/${ASSET}" -C "${WORK}" tixsec
chmod 755 "${WORK}/tixsec"

printf 'Installing TIXSEC system-wide...\n'
"${WORK}/tixsec" install

printf '\nTIXSEC is installed. Next steps:\n'
printf '  tixsec status\n'
printf '  tixsec gui\n'
printf '  sudo tixsec update\n'
