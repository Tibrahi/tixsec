# TIXSEC Complete User and Administrator Guide

## What TIXSEC is

TIXSEC is a local-first endpoint security and investigation system for Linux. It watches supported system activity, applies deterministic security rules, preserves a verifiable activity record, explains what happened in plain language, and supports authorized reversible process containment.

TIXSEC is not an antivirus cloud service. It does not require an account, subscription, remote server, artificial intelligence, or external security product. Everything important runs on the local computer.

SENTINEL is the background engine. The desktop dashboard and terminal are presentation and administration surfaces; closing them does not stop SENTINEL.

## Current protection state

TIXSEC truthfully reports `DEGRADED`, not `ACTIVE`, because some capabilities and privileged deployment checks are still incomplete. `DEGRADED` means the engine is running and the available monitoring is active, while the listed monitoring limits remain.

The product never claims a protection state that is not actually operating.

## Install and start

Rust is needed **only** when building from source. The installed `tixsec` binary has no Rust, crate, or external service dependency at runtime.

### From a source checkout (needs Rust)

```bash
cd /path/to/tixsec
./scripts/install-local.sh
tixsec setup
```

If `cargo` is not installed, the installer stops with instructions. Install Rust with:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

On Debian, Ubuntu, or Kali you can also use:

```bash
sudo apt update && sudo apt install -y cargo rustc
```

### From a prebuilt Linux archive (no Rust needed)

If you have the prebuilt `tixsec-0.1.0-linux-x86_64.tar` archive:

```bash
./scripts/install-prebuilt.sh /path/to/tixsec-0.1.0-linux-x86_64.tar
tixsec setup
```

Or install the binary directly:

```bash
TIXSEC_BINARY=/path/to/tixsec ./scripts/install-local.sh
tixsec setup
```

`setup` prepares local state, creates the device profile, and starts background protection. The default local state folder for a normal user is:

```text
~/.local/state/tixsec
```

### Download from GitHub

After the repository is pushed to GitHub, clone or download it with curl:

```bash
git clone https://github.com/Tibrahi/tixsec.git
cd tixsec
./scripts/install-local.sh
tixsec setup
```

Or download the source archive:

```bash
curl -L https://github.com/Tibrahi/tixsec/archive/refs/heads/main.tar.gz -o tixsec.tar.gz
tar -xzf tixsec.tar.gz
cd tixsec-main
./scripts/install-local.sh
tixsec setup
```

If the repository has not yet been pushed with the current changes, push it first so the GitHub URL contains this version.

### Start automatically when the computer powers on

Boot-before-login protection uses the native Linux systemd service. Run this once with administrator permission:

```bash
sudo tixsec enable
```

If the service already exists and you are updating the installed binary:

```bash
sudo tixsec upgrade
```

To stop automatic startup:

```bash
sudo tixsec disable
```

The service runs SENTINEL as a background system service, keeps it running after failures, and preserves local configuration and evidence during upgrades.

## Everyday commands

These are the short commands a normal user needs most often.

```bash
tixsec setup          # First-time local setup and start
tixsec start          # Start background protection
tixsec stop           # Stop background protection safely
tixsec status         # Short protection status
tixsec dashboard      # Clean terminal dashboard
tixsec gui            # Native graphical dashboard
tixsec history        # Detailed plain-language activity history
tixsec activity       # Short recent activity view
tixsec alerts         # Security alerts
tixsec incidents      # Security incidents
tixsec check          # Quick health and evidence check
tixsec test system    # Check that TIXSEC is installed and working
tixsec test login     # Safe device sign-in test
tixsec test file      # Protected file create/read/update/delete test
tixsec uninstall      # Remove local TIXSEC state
```

## Local tests

### `tixsec test system`

Checks the installed system without changing anything:

- Installation folder and permissions
- Configuration and device profile
- Security rules, network policy, and protection policy
- Activity record and evidence chain
- Running background protection
- Internal self-tests

Example result:

```text
TIXSEC is working normally. 10 of 10 checks passed.
```

Use this after installation, after an update, or whenever you want to confirm that the local system is healthy.

### `tixsec test login`

Safe interactive test of the device sign-in pattern. It does not sign you out, does not change your session, and does not ask for your real system password.

What it does:

1. Shows the real device name and local account mapping.
2. Generates a one-time 4-digit test code for the session.
3. Prompts for a local account and the test code.
4. Type `?` at the test-code prompt to reveal the code.
5. A matching code shows an animated success confirmation.
6. A wrong code shows attempt 1 and attempt 2 feedback.
7. After the third failed attempt, TIXSEC records the repeated failures, triggers its repeated-failure rule, and opens an incident.

Run it with:

```bash
tixsec test login
```

### `tixsec test file`

Safe interactive test of protected file monitoring. It creates only a temporary test folder and file under `/tmp` or under `TIXSEC_TEST_DIR` if you set that variable.

What it does:

1. Creates a test folder and file.
2. Reads the file back.
3. Temporarily adds the test folder to protected locations.
4. Waits for TIXSEC to record the file baseline.
5. Updates the file with flagged test content.
6. Waits for TIXSEC to notice the content change.
7. Confirms that a security alert and incident were created.
8. Deletes the test file and folder and restores the original settings.

Run it with:

```bash
tixsec test file
```

### `tixsec test`

Interactive menu for the three tests above:

```bash
tixsec test
```

## Protected workspace

Create a protected folder under the invoking user's `TixSec` folder:

```bash
sudo /usr/local/bin/tixsec mkdir finance
```

Delete it only after exact confirmation and one device-owner authentication:

```bash
sudo /usr/local/bin/tixsec del dir finance
```

You must type:

```text
delete folder finance
```

Then enter the device owner's native operating-system password when prompted. The command does
not offer a retry loop; a wrong phrase or password fails immediately.

If deletion fails, TIXSEC restores the folder, configuration, baseline, and registry. A dashboard
popup reports the exact operating-system cause and the unlock command. Close the application
using the folder, then run:

```bash
sudo /usr/local/bin/tixsec unlock dir finance
```

The unlock command also requires device-owner authentication. It clears TIXSEC's deletion lock;
it does not force-close applications or break an operating-system file lock. Retry `del dir`
after the lock is cleared.

## Native graphical dashboard

Open it with:

```bash
tixsec gui
```

The dashboard is a native X11/XWayland window with:

- The original animated TIXSEC GIF logo
- Roboto typography from Google Fonts
- Font Awesome interface icons
- Dark and light themes
- Five clear sections: Overview, History, Incidents, Profile, Settings
- Plain-language descriptions instead of internal event names
- Device ID privacy control with an eye icon

When a simulation test session is active, the dashboard labels live production panels as
**LIVE** and simulated activity panels as **SIMULATED**. Run `tixsec test stop` to clear the
simulation session and return the History, Activity, Alerts, and Incidents views to production
records.

### Controls

| Key | Action |
|---|---|
| `1` | Overview |
| `2` | History |
| `3` | Incidents |
| `4` | Profile |
| `5` | Settings |
| `T` | Toggle dark and light theme |
| `E` | Show or hide the device ID |
| `R` | Refresh now |
| `Q` or `Esc` | Close the dashboard |

You can also click the tabs, the theme button, history rows, incident rows, and the eye button next to the device ID.

### Overview

Shows the protection state, engine state, recorded activity count, incident count, monitoring health, recent alerts, recent activity mix, and monitoring limits.

The activity mix is built from real recent records. It does not invent scores or percentages.

### History

Shows recorded actions TIXSEC captured or tried, newest first. Process starts, authentication, file changes, denied network policy actions, enforcement, and meaningful device changes appear here. Process disappearances, duplicate alert records, collector health checks, correlations, first-snapshot discovery, parent relationships, and ordinary network snapshots stay in their dedicated views instead of crowding this list. Click any row to see the full event details in plain language:

- What happened
- When it happened
- Who or what was involved
- Where it happened
- Process information where available
- Source of the record
- Type and action
- Record reference number

Internal names such as `file_content_changed` are translated into normal wording such as "Protected file changed".

### Incidents

Shows security incidents with their status and priority. Click an incident to read what happened and the suggested next step.

### Profile

Shows the live device profile and administrator profile:

- Computer name
- Operating system and version
- Kernel version
- Processor type
- Device ID, hidden by default with an eye toggle
- Profile creation time and readiness
- Signed-in account, account number, active account number, personal folder, and command shell
- Available monitoring and protection features

All profile values come from the actual computer. No sample profile values are displayed.

### Settings

Shows appearance, system settings, and privacy controls:

- Dark/light theme
- Font and logo information
- Data folder, check interval, protection setting, protected locations, sign-in sources, history retention, and activity buffer
- Device ID visibility control with eye icon
- A clear reminder that changes are made from the terminal

## Terminal dashboard

```bash
tixsec dashboard
```

The terminal dashboard shows the computer name, protection state, engine state, activity count, incident count, monitoring health, and next useful commands.

## History and investigation commands

```bash
tixsec history [count]       # Full terminal table of recorded actions
tixsec activity [count]      # Short recent activity
tixsec alerts [count]        # Security alerts
tixsec incidents             # Incident list
tixsec incident show <id>    # Full incident report
tixsec incident investigate <id>
tixsec incident contain <id>
tixsec incident resolve <id>
tixsec incident close <id>
tixsec incident reopen <id>
tixsec correlations [count]  # Related activity links
```

`tixsec history 2` prints a complete table with the requested rows. The table adapts to the
terminal width and wraps long values instead of hiding details.

### Category-specific history

```bash
tixsec auth history <count>
tixsec auth investigate [threshold]
tixsec file history <count>
tixsec process history <count>
tixsec process ancestry <identity>
tixsec network history <count>
```

These show recorded actions in plain language. The advanced raw event command remains available for forensic work:

```bash
tixsec events tail <count>
```

## Monitoring commands

```bash
tixsec collectors            # Monitoring source health
tixsec gaps                  # Current monitoring limits
tixsec network status        # Current network observation
tixsec network policy show   # Local network policy
tixsec network policy validate
```

## Detection and policy commands

```bash
tixsec rules                 # Detection rules
tixsec rules validate
tixsec detect rules
tixsec detect alerts [count]
tixsec policy
tixsec policy validate
```

## Evidence commands

```bash
tixsec evidence status
tixsec evidence verify
tixsec evidence export <folder>
tixsec evidence check-export <folder>
tixsec events status
tixsec events verify
```

Evidence export copies the activity record and hash-linked evidence chain into a separate folder and verifies the copy.

## Protection actions

Process containment pauses a running process with an explicit approval and can be reversed. It does not delete the process.

```bash
tixsec contain <identity> --yes
tixsec release <identity> --yes
tixsec enforcement
```

Only the process owner or root can contain or release a process. Always release a process after an authorized test.

## Configuration and profile commands

```bash
tixsec profile
tixsec config show
tixsec config validate
tixsec details
tixsec doctor
tixsec selftest
tixsec maintenance
tixsec check
```

## Service and release commands

```bash
tixsec service unit-preview
tixsec service status
sudo tixsec enable
sudo tixsec upgrade
sudo tixsec disable
tixsec package [file.tar]
```

`tixsec package` creates a native release archive containing the binary and documentation.

## How the system works

1. **Observation** - SENTINEL reads real Linux process, network, file, and authentication sources.
2. **Normalization** - observations become stable records with timestamps, identity, and integrity checks.
3. **Detection** - deterministic rules match known patterns such as repeated failed sign-ins, protected file changes, denied network policy matches, and process identity reuse.
4. **Correlation** - related records are linked with explicit evidence references and confidence labels.
5. **Incidents** - matched activity creates incidents with timelines and evidence.
6. **Evidence** - the activity record is protected by a hash-linked chain that detects modification.
7. **Response** - an authorized administrator can pause and release a process with verified rollback.
8. **Presentation** - the native dashboard and terminal show the same real engine state.

## Truthful limitations

- TIXSEC currently reports `DEGRADED`, not `ACTIVE`.
- Process and network checks are periodic; very short-lived activity can be missed between checks.
- Authentication text parsing supports OpenSSH sign-in records.
- Network policy evaluation is observation-only; it does not block traffic.
- Protection actions are limited to reversible process containment.
- The dashboard is read-only.
- Root systemd installation and reboot validation require administrator permission and must be run on the target Linux system.
- Windows and macOS are not implemented.
- A local hash chain cannot resist an attacker who has unrestricted root control of the machine.

## Security and privacy

- No real password is requested, stored, or logged by `tixsec test login`.
- No cloud account, telemetry, AI model, or external security service is used.
- Local state directories use private permissions.
- The test commands restore the original settings and remove their temporary files.
- Device ID is hidden by default in the graphical profile and can be revealed with the eye control.

## Responsive dashboard and new protection commands

### Responsive graphical dashboard

`tixsec gui` now adapts automatically to the screen and window size:

- Reads the real screen dimensions and DPI from X11 (and optional `Xft.dpi`), selects the
  nearest Roboto and icon sizes, and opens a centered window sized to 85% of the screen
  (clamped between 800×560 and 1440×900).
- Handles live window resizing (`ConfigureNotify`) and reflows between wide, medium, and
  compact layouts.
- Scrolls with the mouse wheel, arrow keys, and Page Up/Down; shows scrollbars when content
  extends below the fold.
- Visualises real TIXSEC data: protection status ring, engine state, activity count with a
  24-hour bar sparkline, incident count, monitoring health bars, recent alerts, an activity
  mix donut chart with legend, and monitoring limits.
- While a test session is active, the header shows a `SIMULATION` pill and the footer notes
  that simulated data is displayed.

### New protection commands

```bash
tixsec protect                              # protection overview
tixsec protect enable | disable             # toggle the protection setting
tixsec protect baseline list
tixsec protect baseline add <path>          # approve a file or directory baseline
tixsec protect baseline remove <path>
tixsec protect baseline verify
tixsec protect startup baseline
tixsec protect startup verify
tixsec protect network baseline
tixsec protect network verify
tixsec protect backup list
tixsec protect backup add <name> <manifest-file>
tixsec protect backup verify [name]
tixsec protect scan <path>                  # deterministic malicious-file indicators
tixsec monitor                              # collector health and monitoring gaps
tixsec attempts [count]                     # sign-in attempt history and changing-username patterns
tixsec attempts investigate
tixsec logs [count]                         # plain-language security records
tixsec block <ip> --yes                     # verified reversible blackhole route (root)
tixsec unblock <ip> --yes
tixsec network blocks
tixsec maintenance compact --yes            # safe retention compaction
tixsec test evaluate                        # deterministic protection evaluation suite
tixsec test logout | test stop | test show  # manage the isolated simulation session
tixsec install                              # elevated native service installation
```

### Simulation mode

`tixsec test login`, `tixsec test file`, and `tixsec test evaluate` never write simulated
events or incidents into production records. Test data lives under
`runtime/test-session/` and is cleared by `tixsec test stop`.


## Protection state and gates

Protection state is computed from mandatory gates rather than hard-coded:

```bash
tixsec protect gates
```

| Gate | Requirement |
|---|---|
| Installation and policies | State, configuration, profile, rules, network policy, enforcement policy valid |
| Background engine | SENTINEL running and not failed |
| Deployment verification | Root, installed systemd service, or a local deployment with all mandatory collectors operational |
| Protection setting | `protection_enabled = true` (default for new setups; `tixsec protect enable`) |
| Protection domains | `process`, `network`, `authentication`, `file` collectors all operational |
| Evidence integrity | Event store and hash-linked evidence chain valid |

`ACTIVE` means every mandatory gate passes. If any gate fails, the state is `DEGRADED` and
`tixsec protect gates` shows the exact reason. Monitoring limitations (snapshot polling,
unreadable files, privileged-only sources) stay visible in `tixsec gaps`.
