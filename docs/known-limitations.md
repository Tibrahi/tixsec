# TIXSEC Known Limitations

- Process and network observation are snapshot-based; short-lived activity can be missed.
- Linux process-connector support is detected but event ingestion is not active.
- Authentication text parsing supports OpenSSH `sshd`; binary `wtmp`/`btmp` ingestion starts from the latest 16 records.
- Network policy evaluation is observation-only; network blocking is not implemented.
- Enforcement supports reversible process containment only.
- Native GUI targets X11/XWayland and is read-only.
- A local evidence chain cannot resist unrestricted root compromise.
- Root service installation and reboot validation remain pending in the current non-root development session.
- Protection remains `DEGRADED`.
