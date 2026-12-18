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
