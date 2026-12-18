# TIXSEC Administrator Guide

## Install native system service

```bash
sudo tixsec enable
```

This installs the binary to `/usr/local/sbin/tixsec`, writes the native systemd unit, enables boot startup, reloads systemd through native D-Bus, and verifies SENTINEL startup.

## Upgrade safely

```bash
sudo tixsec upgrade
```

Existing local configuration, policies, incidents, and evidence are preserved.

## Inspect service

```bash
tixsec service status
sudo tixsec status
```

## Enforcement

Process containment requires an explicit stable process identity and approval:

```bash
tixsec contain <identity> --yes
tixsec release <identity> --yes
tixsec enforcement
```

Only root or the process owner may contain/release a process.

## Diagnostics

```bash
tixsec doctor
tixsec selftest
tixsec evidence verify
```

## System service removal

```bash
sudo tixsec disable
```

State under `/var/lib/tixsec` is preserved.
