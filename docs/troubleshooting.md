# TIXSEC Troubleshooting

## Dashboard does not open

`tixsec gui` requires X11 or XWayland and a valid `DISPLAY`.

Use:

```bash
tixsec dashboard
```

for the terminal view.

## Engine is not running

```bash
tixsec start
tixsec status
```

If the engine fails, inspect the reason shown in status and run:

```bash
tixsec doctor
tixsec events verify
```

## Evidence verification fails

Run:

```bash
tixsec evidence verify
tixsec doctor
```

Do not delete corrupt evidence. Preserve the state directory for investigation.

## Service installation fails

```bash
tixsec service unit-preview
tixsec service status
```

System installation requires root and a native systemd environment.

## One-command installer returns 404

The one-command installer downloads `install` and `scripts/install-release.sh` from the
public GitHub repository, then downloads the latest release assets from GitHub Releases.

If `curl` returns `404`, verify that:

1. The repository is public: `curl -I https://github.com/Tibrahi/tixsec` returns `200`.
2. The installer exists on `main`:
   `curl -I https://raw.githubusercontent.com/Tibrahi/tixsec/main/install` returns `200`.
3. A published release contains `tixsec-linux-x86_64.tar` (or `tixsec-linux-aarch64.tar`)
   and its `.sha256` file. Pushing a `v*` tag or manually running the **Publish TIXSEC
   release** workflow creates those assets.

If the source repository must stay private, publish `install`, `scripts/install-release.sh`,
and the release assets in a public repository or mirror, then run:

```bash
curl -fsSL https://raw.githubusercontent.com/<public-owner>/<public-repo>/main/install | sudo bash -s tixsec
```

Set `TIXSEC_RAW_URL` and `TIXSEC_RELEASE_URL` when testing a mirror. `tixsec update` also
requires public release assets unless `TIXSEC_UPDATE_URL` points to a public mirror.

## `sudo tixsec` reports command not found

Use the installed absolute path when sudo's secure PATH does not include `/usr/local/bin`:

```bash
sudo /usr/local/bin/tixsec install
sudo /usr/local/bin/tixsec update
sudo /usr/local/bin/tixsec uninstall
```

If a stale `~/.local/bin/tixsec` shadows the system command, remove it or run the system
installer; it removes the user-local launcher after a successful system install. Then run
`hash -r` in the current shell.

## Saved archive extraction or checksum fails

Use the saved archive directly instead of downloading it again:

```bash
sudo bash install tixsec /path/to/tixsec-linux-x86_64.tar
```

The installer verifies the archive hash against `/path/to/tixsec-linux-x86_64.tar.sha256`
when present, or fetches the published checksum. If the checksum file has a different name,
set it explicitly:

```bash
sudo env TIXSEC_ARCHIVE=/path/to/tixsec-linux-x86_64.tar \
  TIXSEC_ARCHIVE_SHA256=/path/to/checksum.sha256 \
  ./scripts/install-release.sh
```

Extraction uses `--no-same-owner` and verifies that the archive contains a regular,
executable `tixsec` binary before installation. If `/tmp` is mounted `noexec`, set
`TMPDIR=/var/tmp` before running the installer.

## SENTINEL startup verification times out

Use a current release. The Linux installer reloads the unit configuration, clears TIXSEC's
prior start-limit failure, then starts SENTINEL in sequence. It reports the last observed
health/identity reason if startup still fails. Automatic retries are bounded, and the installer
does not restart or modify the system D-Bus service.

For an already-downloaded archive, set the variable for this command only:

```bash
sudo env -u TIXSEC_STATE_DIR \
  TIXSEC_ARCHIVE=/path/to/tixsec-linux-x86_64.tar \
  ./scripts/install-release.sh
```

No permanent environment-variable setup is required. Keep the adjacent `.sha256` file beside
the archive, or supply `TIXSEC_ARCHIVE_SHA256=/path/to/checksum.sha256`.
