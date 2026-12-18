#!/usr/bin/env bash
# Install TIXSEC for the current user without root.
#
# Rust is needed only when building from source. The installed binary has no
# runtime dependency on Rust or on any third-party library.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="${HOME}/.local/bin"
BINARY=""

if [[ -n "${TIXSEC_BINARY:-}" ]]; then
    BINARY="${TIXSEC_BINARY}"
elif command -v cargo >/dev/null 2>&1; then
    # TIXSEC has no crate dependencies. Older Cargo versions reject a
    # lockfile written by a newer Cargo, so remove any generated lockfile
    # before building.
    if [[ -f "${ROOT}/Cargo.lock" ]] && grep -q '^version = [4-9]' "${ROOT}/Cargo.lock"; then
        rm -f "${ROOT}/Cargo.lock"
    fi
    (cd "$ROOT" && cargo build --release)
    BINARY="${ROOT}/target/release/tixsec"
elif [[ -x "${ROOT}/target/release/tixsec" ]]; then
    BINARY="${ROOT}/target/release/tixsec"
    printf 'Rust is not installed; using the existing release binary at %s\n' "$BINARY"
else
    cat >&2 <<'MESSAGE'
TIXSEC needs Rust (cargo) only when building from source.

Install Rust on this computer, then run this script again:
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  source "$HOME/.cargo/env"

On Debian, Ubuntu, or Kali you can also use:
  sudo apt update && sudo apt install -y cargo rustc

Rust is not needed at runtime. To install a prebuilt binary instead:
  TIXSEC_BINARY=/path/to/tixsec ./scripts/install-local.sh
MESSAGE
    exit 1
fi

if [[ ! -x "$BINARY" ]]; then
    printf 'TIXSEC binary not found or not executable: %s\n' "$BINARY" >&2
    exit 1
fi

mkdir -p "$INSTALL_DIR"
cp "$BINARY" "$INSTALL_DIR/.tixsec.new"
chmod 755 "$INSTALL_DIR/.tixsec.new"
mv -f "$INSTALL_DIR/.tixsec.new" "$INSTALL_DIR/tixsec"

printf 'Installed TIXSEC to %s/tixsec\n' "$INSTALL_DIR"
printf 'Next: tixsec setup\n'
