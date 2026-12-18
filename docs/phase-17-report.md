# Phase 17 Engineering Report

## Implemented

- Native USTAR release packaging via `tixsec package [file.tar]`.
- Package contains:
  - Native `tixsec` binary
  - README
  - Architecture and capability documentation
  - Risk register and traceability
  - All phase reports
  - User, administrator, security, troubleshooting, limitation, and release-note documents
- Package output includes:
  - Package path
  - Byte size
  - Included file count
  - Package SHA-256
- Safe system-service upgrade command: `sudo tixsec upgrade`.
- Upgrade uses explicit replacement and preserves existing configuration, policies, incidents, and evidence.
- Existing native systemd service installation and removal commands remain:
  - `sudo tixsec enable`
  - `sudo tixsec disable`
- Local uninstall remains:
  - `tixsec uninstall`
- User documentation:
  - `docs/user-guide.md`
- Administrator documentation:
  - `docs/admin-guide.md`
- Security documentation:
  - `docs/security.md`
- Troubleshooting documentation:
  - `docs/troubleshooting.md`
- Known limitations:
  - `docs/known-limitations.md`
- Release notes:
  - `docs/release-notes.md`

## Validation

```text
cargo fmt --check
cargo test
cargo build --release
```

Results:

```text
55 unit tests passed
21 integration tests passed
3 environment-dependent tests ignored
0 failures
```

Native release package validation:

```text
Release package created: /tmp/tixsec-release-test.tar
Package bytes: 1193472
Included files: 30
Package SHA-256: 16110071c149698e2a9fe38c1920c813ddc3569066fa43b20b6729b38d489bc9
```

The archive was inspected with a standard tar reader and contained the binary, README, architecture, policy, traceability, phase reports, and user/admin/security/troubleshooting documentation.

## Privileged acceptance status

The current development session is non-root. The following live checks remain pending:

- Running `sudo tixsec enable` on a real systemd host.
- Confirming service-managed SENTINEL startup.
- Rebooting and confirming automatic startup.
- Running `sudo tixsec upgrade`.
- Running `sudo tixsec disable`.

The code paths are implemented and non-root authorization behavior is validated, but live root results are not claimed.

## Limitations

- No signed package or external trusted authenticity anchor is implemented.
- Package archive is uncompressed USTAR.
- Privileged service installation and reboot validation remain outstanding.
- Protection remains `DEGRADED`.

## Acceptance

**Phase 17 implementation accepted for native packaging and documentation. Full release acceptance remains pending privileged service-install and reboot validation.**
