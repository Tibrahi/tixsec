#!/usr/bin/env bash
# TIXSEC local end-to-end feature test harness.
#
# This script exercises every locally available TIXSEC feature against an
# isolated state directory. It uses the local OpenSSH server/client only to
# generate real authentication attempts for the demo; TIXSEC itself remains
# native Rust with zero third-party crates.

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="${TIXSEC_BIN:-$REPO_DIR/target/release/tixsec}"
ROOT="${TIXSEC_TEST_DIR:-/tmp/tixsec-all-local-test}"
AUTH_DEMO="$SCRIPT_DIR/auth-demo.sh"
STATE="$ROOT/state"
STARTED_DEMO=0
SLEEP_PID=""

die() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$SLEEP_PID" ]; then
        kill "$SLEEP_PID" 2>/dev/null || true
        wait "$SLEEP_PID" 2>/dev/null || true
    fi
    if [ "$STARTED_DEMO" = "1" ]; then
        TIXSEC_DEMO_DIR="$ROOT" TIXSEC_BIN="$BIN" "$AUTH_DEMO" stop >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

case "$ROOT" in
    /tmp/*) ;;
    *) die "TIXSEC_TEST_DIR must be under /tmp (got: $ROOT)" ;;
esac

[ -x "$BIN" ] || die "TIXSEC binary not found at $BIN. Build it first with: cargo build --release"
[ -x "$AUTH_DEMO" ] || die "Missing local auth demo helper: $AUTH_DEMO"

section() {
    printf '\n=== %s ===\n' "$1"
}

run() {
    TIXSEC_STATE_DIR="$STATE" "$BIN" "$@"
}

rm -rf "$ROOT"
mkdir -p "$ROOT"

section "1. Setup, status, and local uninstall (isolated state)"
TIXSEC_STATE_DIR="$ROOT/setup-state" "$BIN" setup
TIXSEC_STATE_DIR="$ROOT/setup-state" "$BIN" status | sed -n '1,12p'
TIXSEC_STATE_DIR="$ROOT/setup-state" "$BIN" uninstall

section "2. Start isolated auth + file demo state"
export TIXSEC_DEMO_DIR="$ROOT"
export TIXSEC_BIN="$BIN"
"$AUTH_DEMO" start
STARTED_DEMO=1

section "3. Trigger 3 failed SSH authentication attempts"
"$AUTH_DEMO" attack

section "4. Trigger a protected-file change"
"$AUTH_DEMO" file

section "5. Inspect authentication, detections, incidents, and file history"
"$AUTH_DEMO" show
run auth investigate 3

section "6. Core status and diagnostics"
run version
run status | sed -n '1,24p'
run profile | sed -n '1,24p'
run config validate
run collectors
run gaps
run doctor
run selftest
run maintenance
run check

section "7. Dashboard and activity"
run dashboard
run activity

section "8. Rules, network policy, network observation, and correlations"
run rules validate
run rules | sed -n '1,40p'
run network status
run network policy validate
run network policy show
run network history 10
run correlations 20

section "9. Event store and evidence verification/export"
run events status
run events verify
run events tail 10
run evidence status
run evidence verify
run evidence export "$ROOT/evidence-export"
run evidence check-export "$ROOT/evidence-export"

section "10. Process lifecycle, ancestry, and reversible containment"
/bin/sleep 60 &
SLEEP_PID=$!
sleep 0.5
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id)"
AFTER_COMM="$(sed 's/.*) //' "/proc/$SLEEP_PID/stat")"
START_TICKS="$(printf '%s\n' "$AFTER_COMM" | awk '{print $20}')"
IDENTITY="boot:$BOOT_ID/pid:$SLEEP_PID/start:$START_TICKS"
echo "Test process identity: $IDENTITY"
run process history 10
run process ancestry "$IDENTITY"
if run contain "$IDENTITY" >/dev/null 2>&1; then
    die "process containment without --yes must be denied"
fi
echo "PASS: containment without --yes was denied"
run contain "$IDENTITY" --yes
PROC_STATE="$(sed 's/.*) //' "/proc/$SLEEP_PID/stat" | awk '{print $1}')"
[ "$PROC_STATE" = "T" ] || die "expected stopped process state T, got $PROC_STATE"
echo "PASS: process is contained (state T)"
run release "$IDENTITY" --yes
PROC_STATE="$(sed 's/.*) //' "/proc/$SLEEP_PID/stat" | awk '{print $1}')"
[ "$PROC_STATE" != "T" ] || die "process release did not restore execution"
echo "PASS: process release verified"
kill "$SLEEP_PID" 2>/dev/null || true
wait "$SLEEP_PID" 2>/dev/null || true
SLEEP_PID=""
run enforcement

section "11. Incident lifecycle"
INCIDENT_LIST="$(run incidents)"
INCIDENT_ID="$(printf '%s\n' "$INCIDENT_LIST" | awk '/INC-/{print $1; exit}')"
[ -n "$INCIDENT_ID" ] || die "expected at least one reconstructed incident"
run incident show "$INCIDENT_ID"
run incident investigate "$INCIDENT_ID"
run incident resolve "$INCIDENT_ID"
run incident close "$INCIDENT_ID"
run incidents

section "12. Native release package and service inspection"
run package "$ROOT/tixsec-test.tar"
ls -l "$ROOT/tixsec-test.tar"
run service unit-preview | sed -n '1,40p'
run service status

section "13. Native graphical dashboard"
GUI_MODE="${TIXSEC_TEST_GUI:-auto}"
if [ "$GUI_MODE" = "1" ] || { [ "$GUI_MODE" = "auto" ] && [ -n "${DISPLAY:-}" ]; }; then
    echo "Opening TIXSEC dashboard. Close it with q or Esc to continue."
    run gui
else
    echo "GUI skipped in this environment. Open it manually with:"
    echo "TIXSEC_STATE_DIR=\"$STATE\" \"$BIN\" gui"
fi

section "14. Stop demo services"
"$AUTH_DEMO" stop
STARTED_DEMO=0

section "Result"
echo "All local TIXSEC feature checks completed."
echo "State preserved at: $STATE"
echo "Inspect again: TIXSEC_STATE_DIR=\"$STATE\" \"$BIN\" dashboard"
echo "Open GUI again: TIXSEC_STATE_DIR=\"$STATE\" \"$BIN\" gui"
echo "Clean up: TIXSEC_DEMO_DIR=\"$ROOT\" \"$AUTH_DEMO\" clean"

if [ "${TIXSEC_TEST_CLEAN:-0}" = "1" ]; then
    TIXSEC_DEMO_DIR="$ROOT" TIXSEC_BIN="$BIN" "$AUTH_DEMO" clean
fi
