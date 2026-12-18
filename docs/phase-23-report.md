# Phase 23 Report — Publishing, One-Command Download, and `tixsec update`

## Published release layout
- Stable asset names per architecture:
  - `tixsec-linux-x86_64.tar` + `tixsec-linux-x86_64.tar.sha256`
  - `tixsec-linux-aarch64.tar` + `tixsec-linux-aarch64.tar.sha256`
- Base URL: `https://github.com/Tibrahi/tixsec/releases/latest/download`
- Override for mirrors/testing: `TIXSEC_UPDATE_URL`.

## Publishing
- `scripts/publish-release.sh` builds the release binary, creates the archive with
  `tixsec package`, writes the SHA-256 file, and publishes with `gh release create/upload`
  when authenticated. Otherwise it prints the commit/tag/push commands.
- `.github/workflows/release.yml` triggers on `v*` tags, builds x86_64 (and aarch64 when the
  arm runner is available), packages, checksums, and creates/updates the GitHub release.

## Download and install command
```sh
curl -fsSL https://raw.githubusercontent.com/Tibrahi/tixsec/main/scripts/install-release.sh | sudo bash
```
The script detects the architecture, downloads the archive and checksum, verifies SHA-256,
extracts `tixsec`, and runs `tixsec install`.

## `tixsec update`
- `tixsec update --check` downloads the checksum and archive, verifies SHA-256, extracts the
  staged binary, reads its `--version`, and reports whether an update is available.
- `sudo tixsec update` installs the verified binary through the systemd deployment path and
  restarts SENTINEL while preserving configuration and state.
- Non-root user-local installs replace the current binary atomically and restart a running
  local engine; when a system install exists, non-root update asks for `sudo tixsec update`.
- Tampered checksum files abort the update before any binary is replaced.

## Validation
- `cargo fmt --check` and `cargo test` pass.
- Cross-target checks pass for Windows x86_64 and macOS x86_64/aarch64.
- Local HTTP release-server test: `update --check`, same-version no-op, `update --force`
  (download + checksum + replace), and tampered-checksum rejection all verified.
