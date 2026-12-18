#!/usr/bin/env bash
# TIXSEC local authentication-monitoring demo harness.
#
# This script is a local test fixture only. TIXSEC itself does not invoke sshd,
# ssh, or any external security tool. The temporary sshd listens only on
# 127.0.0.1 and does not modify the current login session or system auth logs.

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="${TIXSEC_BIN:-$REPO_DIR/target/release/tixsec}"
ROOT="${TIXSEC_DEMO_DIR:-/tmp/tixsec-auth-demo}"
STATE="$ROOT/state"
PORT="${TIXSEC_DEMO_PORT:-22222}"
AUTH_LOG="$ROOT/auth-demo.log"
PROTECTED="$ROOT/protected"
WATCHED="$PROTECTED/watched.txt"
SSHD_CONFIG="$ROOT/sshd_config"
SSHD_PID="$ROOT/sshd.pid"
ASKPASS="$ROOT/askpass.sh"
SSHD_BIN="${TIXSEC_DEMO_SSHD:-/usr/sbin/sshd}"

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

require_binary() {
    [ -x "$BIN" ] || die "TIXSEC binary not found at $BIN. Build it with: cargo build --release"
}

sshd_running() {
    [ -f "$SSHD_PID" ] && kill -0 "$(cat "$SSHD_PID")" 2>/dev/null
}

setup_files() {
    mkdir -p "$PROTECTED"
    if [ ! -f "$WATCHED" ]; then
        printf 'TIXSEC local demo baseline\n' >"$WATCHED"
    fi
    if [ ! -f "$ROOT/host_key" ]; then
        command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen is required for the local SSH demo"
        ssh-keygen -q -t ed25519 -N '' -f "$ROOT/host_key"
    fi
    cat >"$ASKPASS" <<'EOF'
#!/bin/sh
printf 'WrongDemoPassword!\n'
EOF
    chmod 700 "$ASKPASS"
    cat >"$SSHD_CONFIG" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $ROOT/host_key
PidFile $SSHD_PID
LogLevel VERBOSE
UsePAM no
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication no
PermitRootLogin no
StrictModes no
MaxAuthTries 1
EOF
    if [ ! -f "$AUTH_LOG" ]; then
        : >"$AUTH_LOG"
    fi
}

start_sshd() {
    setup_files
    if sshd_running; then
        echo "Demo sshd already running on 127.0.0.1:$PORT"
        return
    fi
    [ -x "$SSHD_BIN" ] || die "OpenSSH server not found at $SSHD_BIN"
    "$SSHD_BIN" -f "$SSHD_CONFIG" -E "$AUTH_LOG"
    for _ in {1..30}; do
        if sshd_running; then
            echo "Demo sshd started on 127.0.0.1:$PORT (loopback only)"
            return
        fi
        sleep 0.1
    done
    die "Demo sshd did not start; inspect $AUTH_LOG"
}

configure_state() {
    if [ ! -f "$STATE/config/settings.conf" ]; then
        TIXSEC_STATE_DIR="$STATE" "$BIN" init >/dev/null
    fi
    TIXSEC_STATE_DIR="$STATE" "$BIN" stop >/dev/null 2>&1 || true
    sed -i 's|^health_check_interval_ms = .*|health_check_interval_ms = 200|' "$STATE/config/settings.conf"
    sed -i "s|^protected_paths = .*|protected_paths = ${PROTECTED//&/\\&}|" "$STATE/config/settings.conf"
    sed -i "s|^authentication_logs = .*|authentication_logs = ${AUTH_LOG//&/\\&}|" "$STATE/config/settings.conf"
}

start_demo() {
    require_binary
    start_sshd
    configure_state
    TIXSEC_STATE_DIR="$STATE" "$BIN" start
    echo "Demo state: $STATE"
    echo "Next: $0 attack   then: $0 file   then: $0 show"
    echo "Graphical view: $0 gui"
}

attack_demo() {
    require_binary
    sshd_running || die "Demo sshd is not running. Run: $0 start"
    command -v ssh >/dev/null 2>&1 || die "ssh client is required for the local SSH demo"
    for attempt in 1 2 3; do
        SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force DISPLAY="${DISPLAY:-:0}" \
            ssh -o ConnectTimeout=3 -o NumberOfPasswordPrompts=1 -o LogLevel=ERROR \
                -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
                -o PreferredAuthentications=password -o PubkeyAuthentication=no \
                -p "$PORT" demo_target@127.0.0.1 true </dev/null >/dev/null 2>&1 || true
        echo "Failed SSH password attempt $attempt/3 sent to 127.0.0.1:$PORT as demo_target"
    done
    echo "Waiting briefly for TIXSEC to persist the authentication events..."
    sleep 2
}

file_demo() {
    require_binary
    [ -f "$WATCHED" ] || die "Protected demo file is missing. Run: $0 start"
    printf 'demo change %s\n' "$(date +%s)" >>"$WATCHED"
    echo "Protected file changed: $WATCHED"
    echo "Waiting briefly for TIXSEC to persist the file-integrity event..."
    sleep 2
}

show_demo() {
    require_binary
    echo "=== STATUS ==="
    TIXSEC_STATE_DIR="$STATE" "$BIN" status | sed -n '1,12p'
    echo "=== AUTHENTICATION HISTORY ==="
    TIXSEC_STATE_DIR="$STATE" "$BIN" auth history 12
    echo "=== ALERTS ==="
    TIXSEC_STATE_DIR="$STATE" "$BIN" alerts 10
    echo "=== INCIDENTS ==="
    TIXSEC_STATE_DIR="$STATE" "$BIN" incidents
    echo "=== PROTECTED FILE HISTORY ==="
    TIXSEC_STATE_DIR="$STATE" "$BIN" file history 10
}

stop_demo() {
    if [ -x "$BIN" ]; then
        if TIXSEC_STATE_DIR="$STATE" "$BIN" status 2>/dev/null | grep -q '^SENTINEL running: yes'; then
            TIXSEC_STATE_DIR="$STATE" "$BIN" stop
        else
            echo "TIXSEC engine is not running."
        fi
    fi
    if sshd_running; then
        kill "$(cat "$SSHD_PID")" 2>/dev/null || true
        for _ in {1..30}; do
            sshd_running || break
            sleep 0.1
        done
    fi
    rm -f "$SSHD_PID"
    echo "Demo stopped. State preserved in $STATE"
}

clean_demo() {
    stop_demo >/dev/null 2>&1 || true
    rm -rf "$ROOT"
    echo "Removed demo directory $ROOT"
}

case "${1:-help}" in
    start)
        start_demo
        ;;
    attack)
        attack_demo
        ;;
    file)
        file_demo
        ;;
    show)
        show_demo
        ;;
    gui)
        require_binary
        TIXSEC_STATE_DIR="$STATE" "$BIN" gui
        ;;
    dashboard)
        require_binary
        TIXSEC_STATE_DIR="$STATE" "$BIN" dashboard
        ;;
    stop)
        stop_demo
        ;;
    clean)
        clean_demo
        ;;
    *)
        cat <<EOF
TIXSEC local auth demo

  $0 start       Start loopback sshd + TIXSEC demo engine
  $0 attack      Send 3 failed SSH password attempts as demo_target
  $0 file        Modify the protected demo file
  $0 show        Show auth history, alerts, incidents, and file history
  $0 gui         Open the native TIXSEC dashboard for the demo state
  $0 dashboard   Show the terminal dashboard for the demo state
  $0 stop        Stop the demo engine and sshd (state is preserved)
  $0 clean       Stop and remove the temporary demo directory

Optional overrides:
  TIXSEC_DEMO_PORT=22222   choose another loopback port
  TIXSEC_DEMO_DIR=/tmp/x   choose another temporary demo directory
  TIXSEC_BIN=/path/tixsec  choose another TIXSEC binary
EOF
        ;;
esac
