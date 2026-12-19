#!/usr/bin/env bash
# Build and publish a stable TIXSEC release archive and checksum.
#
# Usage:
#   ./scripts/publish-release.sh
#
# Publishing uses the GitHub CLI (gh) when installed and authenticated.
# Otherwise it builds dist/ locally and prints the tag/push commands for
# GitHub Actions (.github/workflows/release.yml) to publish the release.
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *)
        printf 'Unsupported architecture: %s\n' "$ARCH" >&2
        exit 1
        ;;
esac

HOST_OS="$(uname -s)"
case "$HOST_OS" in
    Linux) PLATFORM="linux" ;;
    Darwin) PLATFORM="macos" ;;
    MINGW*|MSYS*|CYGWIN*|Windows_NT) PLATFORM="windows" ;;
    *)
        printf 'Unsupported operating system: %s\n' "$HOST_OS" >&2
        exit 1
        ;;
esac

ASSET="tixsec-${PLATFORM}-${ARCH}.tar"
TAG="v${VERSION}"

printf 'Building TIXSEC %s for %s/%s...\n' "$VERSION" "$PLATFORM" "$ARCH"
cargo build --release

mkdir -p dist
rm -f "dist/${ASSET}" "dist/${ASSET}.sha256"

printf 'Packaging %s...\n' "$ASSET"
./target/release/tixsec package "dist/${ASSET}"

printf 'Writing SHA-256 checksum...\n'
(
    cd dist
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${ASSET}" > "${ASSET}.sha256"
    else
        shasum -a 256 "${ASSET}" > "${ASSET}.sha256"
    fi
)

printf '\nRelease artifacts:\n'
ls -lh "dist/${ASSET}" "dist/${ASSET}.sha256"
cat "dist/${ASSET}.sha256"

if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    VISIBILITY="$(gh repo view --json visibility --jq .visibility 2>/dev/null || true)"
    if [[ -n "$VISIBILITY" && "$VISIBILITY" != "PUBLIC" ]]; then
        printf '\nWarning: repository visibility is %s; unauthenticated curl install/update require PUBLIC.\n' "$VISIBILITY" >&2
    fi
    printf '\nEnsure your latest commits are on origin/main before publishing.\n'
    printf 'Publishing GitHub release %s...\n' "$TAG"
    if gh release view "$TAG" >/dev/null 2>&1; then
        gh release upload "$TAG" "dist/${ASSET}" "dist/${ASSET}.sha256" --clobber
    else
        gh release create "$TAG" "dist/${ASSET}" "dist/${ASSET}.sha256" \
            --title "TIXSEC ${TAG}" --generate-notes
    fi
    printf 'Published: https://github.com/Tibrahi/tixsec/releases/tag/%s\n' "$TAG"
    printf 'Install command:\n'
    printf '  curl -fsSL https://raw.githubusercontent.com/Tibrahi/tixsec/main/install | sudo bash -s tixsec\n'
else
    printf '\nGitHub CLI (gh) is not authenticated on this machine.\n'
    if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
        printf 'Tag %s already exists locally. Push the release with:\n' "$TAG"
        printf '  git push origin main\n'
        printf '  git push origin %s\n' "$TAG"
    else
        printf 'Commit and push the release, then create and push the tag:\n'
        printf '  git add -A && git commit -m "Release TIXSEC %s"\n' "$VERSION"
        printf '  git push origin main\n'
        printf '  git tag -a %s -m "TIXSEC %s"\n' "$TAG" "$VERSION"
        printf '  git push origin %s\n' "$TAG"
    fi
    printf '\nGitHub Actions will build and publish the release automatically.\n'
    printf 'Or install/login to gh and re-run ./scripts/publish-release.sh.\n'
    printf '\nNote: the repository must be public for unauthenticated curl install/update.\n'
fi
