# Roadmap

The full plan lives in the design document of the Linux Hardening project.

## Phase 0 — base (done)

- Git history, clean-up, shared tooling configuration.
- Async execution and AsyncSSH.
- Rule schema v2 (command + parse + expect) and migrated catalogue for Debian/Ubuntu,
  RHEL family and Alpine.

## Phase 1 — foundations

- All SSH authentication variants (password, encrypted keys, agent/Pageant, certificates,
  keyboard-interactive), multi-hop ProxyJump, `~/.ssh/config` import, keyring.
- First-use host keys: show the SHA256 fingerprint and let the user accept it.
- `su` and `doas` elevation.
- Role detection, unauthenticated port scan, scoring, richer inventories.

## Phase 2 — audit catalogue

30–40 rules across SSH, accounts, sudo, sysctl, firewall, services, files, updates,
logging and mounts; HTML/JSON reports with score and branding.

## Phase 3 — apply mode

Typed fixes, verified backups on the server and locally, `CHANGES.md`, `rollback.sh`,
`manifest.json`, history and undo, anti-lockout protection and the system tests on VMs.

## Phase 4 — TUI and release

Textual interface, alexei-it theme, CI on Linux/macOS/Windows, packaging.
