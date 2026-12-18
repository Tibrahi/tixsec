# TIXSEC User Guide

## First-time local setup

```bash
tixsec setup
```

This initializes local TIXSEC state and starts the SENTINEL background engine.

## Daily use

```bash
tixsec gui          # native graphical dashboard (X11/XWayland)
tixsec dashboard    # terminal dashboard
tixsec status       # short status
tixsec activity     # recent activity
tixsec alerts       # detections
tixsec incidents    # reconstructed incidents
tixsec check        # health and evidence check
tixsec stop         # stop safely
tixsec start        # start again
```

## Protection state

TIXSEC currently reports `DEGRADED`, not `ACTIVE`, because required security phases and privileged deployment validation are still incomplete.

## Native dashboard

```bash
tixsec gui
```

The native X11/XWayland dashboard provides:

- Roboto typography rendered from an embedded Google Fonts bitmap atlas.
- The original animated TIXSEC GIF logo.
- Font Awesome interface icons.
- Dark and light themes, persisted under the local state directory.
- Overview, History, Incidents, Profile, and Settings pages.
- Live device profile data fetched from the original machine (`/proc/sys/kernel/*`, `/etc/os-release`, `/etc/machine-id`, `/proc/self/status`, `/etc/passwd`).
- Device ID privacy control with an eye toggle.

Controls:

- `1` Overview
- `2` History
- `3` Incidents
- `4` Profile
- `5` Settings
- `T` toggle dark/light theme
- `E` show/hide device ID
- `R` refresh now
- `Q` or `Esc` close

You can also click the navigation tabs and the theme button.

## Local tests

```bash
tixsec test system   # check that TIXSEC is installed and working
tixsec test login    # safe device sign-in test without signing out
tixsec test file     # protected file create/read/update/delete test
tixsec test          # choose a test interactively
```

See [Complete system guide](system-guide.md) for every command, every dashboard section, and the full feature guide.

## Local uninstall

```bash
tixsec uninstall
```

This stops the local engine and removes verified local state while preserving the installed binary.

## Local authentication demo (no logout)

To demonstrate real SSH authentication monitoring while recording the screen without logging out the current user:

```bash
./scripts/auth-demo.sh clean
./scripts/auth-demo.sh start
./scripts/auth-demo.sh attack
./scripts/auth-demo.sh file
./scripts/auth-demo.sh show
./scripts/auth-demo.sh gui
./scripts/auth-demo.sh stop
```

The demo uses a temporary loopback-only SSH server and an isolated state directory under `/tmp/tixsec-auth-demo`. It does not modify `/var/log/auth.log`, `/var/log/secure`, or the current login session. TIXSEC still reports `DEGRADED` because protection is incomplete.

See [Local authentication demo](local-auth-demo.md) for the full manual commands and cleanup.
