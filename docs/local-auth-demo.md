# TIXSEC Local Authentication Demo

This guide shows real TIXSEC authentication monitoring on one Linux machine without logging out the current user and without changing the system authentication log.

The demo uses a temporary OpenSSH server bound to `127.0.0.1` on a high port. The temporary server is a test fixture only; TIXSEC itself remains native Rust with no third-party crates and does not invoke `sshd` or any other external tool at runtime.

## Safety and truthfulness

- The temporary `sshd` listens only on `127.0.0.1` and uses a temporary host key under `/tmp/tixsec-auth-demo`.
- The current desktop/login session is not touched.
- `/var/log/auth.log`, `/var/log/secure`, and system SSH configuration are not modified.
- TIXSEC uses an isolated temporary state directory.
- TIXSEC reports `DEGRADED`, not `ACTIVE`, because privileged service validation and other protection capabilities remain incomplete.
- `tixsec auth history` can also show real host `wtmp` login records. The demo events are the `account:demo_target` entries from the temporary `sshd` log.

## Prerequisites

```bash
cargo build --release
```

The demo harness needs the local OpenSSH server and client (`sshd`, `ssh`, `ssh-keygen`). These are only used to generate real SSH authentication attempts for the demo. No root access is required when using the default high port `22222`.

`scripts/auth-demo.sh` is a development test harness in the source checkout. It is not compiled into TIXSEC and is not included in the release package.

## One-command full local feature test

To exercise all locally available features against one isolated state directory:

```bash
./scripts/test-all-local.sh
```

This runs setup/status/uninstall, the auth demo, protected-file monitoring, diagnostics, self-tests, dashboards, rules, network observation/policy, correlations, event-store and evidence verification/export, reversible process containment, incident lifecycle commands, native packaging, service inspection, and the native GUI when `DISPLAY` is available.

Useful environment options:

```bash
TIXSEC_TEST_GUI=0 ./scripts/test-all-local.sh       # skip opening the GUI
TIXSEC_TEST_CLEAN=1 ./scripts/test-all-local.sh     # remove the temporary state at the end
TIXSEC_TEST_DIR=/tmp/my-tixsec-test ./scripts/test-all-local.sh
```

## Quick screen-recording flow

Open two or three terminals. Keep the TIXSEC state directory the same in each terminal (the script defaults to `/tmp/tixsec-auth-demo`).

### Terminal 1 — start the local demo engine

```bash
./scripts/auth-demo.sh clean
./scripts/auth-demo.sh start
```

This starts a loopback-only `sshd` on `127.0.0.1:22222`, initializes a temporary TIXSEC state directory, and starts SENTINEL.

### Terminal 2 — open the visual dashboard

```bash
./scripts/auth-demo.sh gui
```

The native X11/XWayland dashboard stays read-only. Press `q` or `Esc` to close it. Use `./scripts/auth-demo.sh dashboard` for the terminal view.

### Terminal 3 — trigger real failed authentication attempts

```bash
./scripts/auth-demo.sh attack
```

This makes three failed SSH password attempts for the temporary account `demo_target` against `127.0.0.1:22222`. The attempts are recorded by the temporary `sshd` into `/tmp/tixsec-auth-demo/auth-demo.log`.

### Show what TIXSEC recorded

```bash
./scripts/auth-demo.sh show
```

Expected evidence:

- Authentication history contains three `account:demo_target` events with `Result: invalid_user` and `Operation: ssh_login_attempt`.
- Detection `TIXSEC-AUTH-001` with result `high` cites those three events as evidence.
- An open incident is created for `TIXSEC-AUTH-001`.

### Trigger a protected-file change

```bash
./scripts/auth-demo.sh file
./scripts/auth-demo.sh show
```

The demo modifies `/tmp/tixsec-auth-demo/protected/watched.txt`. TIXSEC records native inotify events, a SHA-256 `file_content_changed` event, and detection `TIXSEC-FILE-001` with a medium-severity incident.

### Stop and clean up

```bash
./scripts/auth-demo.sh stop
./scripts/auth-demo.sh clean
```

`stop` preserves the temporary state for inspection. `clean` stops the demo engine and removes `/tmp/tixsec-auth-demo`.

## Manual flow (without the helper script)

Use this if you want every command visible while recording.

```bash
export DEMO=/tmp/tixsec-auth-demo
export STATE=$DEMO/state
export BIN=./target/release/tixsec

rm -rf "$DEMO"
mkdir -p "$DEMO/protected"
printf 'TIXSEC local demo baseline\n' > "$DEMO/protected/watched.txt"
ssh-keygen -q -t ed25519 -N '' -f "$DEMO/host_key"

cat > "$DEMO/sshd_config" <<EOF
Port 22222
ListenAddress 127.0.0.1
HostKey $DEMO/host_key
PidFile $DEMO/sshd.pid
LogLevel VERBOSE
UsePAM no
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication no
PermitRootLogin no
StrictModes no
MaxAuthTries 1
EOF

/usr/sbin/sshd -f "$DEMO/sshd_config" -E "$DEMO/auth-demo.log"
```

Initialize and configure an isolated TIXSEC state directory:

```bash
TIXSEC_STATE_DIR="$STATE" "$BIN" init
sed -i 's/^health_check_interval_ms = .*/health_check_interval_ms = 200/' "$STATE/config/settings.conf"
sed -i "s|^protected_paths = .*|protected_paths = $DEMO/protected|" "$STATE/config/settings.conf"
sed -i "s|^authentication_logs = .*|authentication_logs = $DEMO/auth-demo.log|" "$STATE/config/settings.conf"
TIXSEC_STATE_DIR="$STATE" "$BIN" start
```

Create three failed SSH attempts without an interactive password prompt:

```bash
cat > "$DEMO/askpass.sh" <<'EOF'
#!/bin/sh
printf 'WrongDemoPassword!\n'
EOF
chmod +x "$DEMO/askpass.sh"

for port in 51001 51002 51003; do
  SSH_ASKPASS="$DEMO/askpass.sh" SSH_ASKPASS_REQUIRE=force DISPLAY="${DISPLAY:-:0}" \
    ssh -o ConnectTimeout=3 -o NumberOfPasswordPrompts=1 -o LogLevel=ERROR \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -p 22222 demo_target@127.0.0.1 true >/dev/null 2>&1 || true
done
```

Wait a few seconds, then inspect:

```bash
TIXSEC_STATE_DIR="$STATE" "$BIN" auth history 12
TIXSEC_STATE_DIR="$STATE" "$BIN" alerts 10
TIXSEC_STATE_DIR="$STATE" "$BIN" incidents
TIXSEC_STATE_DIR="$STATE" "$BIN" file history 10
TIXSEC_STATE_DIR="$STATE" "$BIN" gui
```

Change the protected demo file to show file-integrity detection:

```bash
printf 'changed %s\n' "$(date +%s)" >> "$DEMO/protected/watched.txt"
sleep 2
TIXSEC_STATE_DIR="$STATE" "$BIN" alerts 10
TIXSEC_STATE_DIR="$STATE" "$BIN" incidents
```

Stop and remove the temporary demo:

```bash
TIXSEC_STATE_DIR="$STATE" "$BIN" stop
kill "$(cat "$DEMO/sshd.pid")" 2>/dev/null || true
rm -rf "$DEMO"
```

## Notes

- If port `22222` is busy, use `TIXSEC_DEMO_PORT=22223 ./scripts/auth-demo.sh start` and use the same value for the other commands.
- Authentication offsets are persisted in `state/runtime/authentication.offsets`, so restarting SENTINEL does not replay already-ingested authentication lines.
- The demo does not change the current user session and does not perform a real login or logout.
- Process containment (`tixsec contain <identity> --yes`) is a separate reversible action and is not needed for this authentication demonstration.
