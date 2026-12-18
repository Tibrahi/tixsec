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

## Local uninstall

```bash
tixsec uninstall
```

This stops the local engine and removes verified local state while preserving the installed binary.
