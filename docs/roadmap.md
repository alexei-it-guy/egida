# Roadmap

The full plan lives in the design document of the Linux Hardening project.

## Phase 0 — base (done)

- Git history, clean-up, shared tooling configuration.
- Async execution and AsyncSSH.
- Rule schema v2 (command + parse + expect) and migrated catalogue for Debian/Ubuntu,
  RHEL family and Alpine.

## Phase 1 — foundations

- SSH password authentication through the masked TUI field is implemented. Encrypted
  private keys are decrypted locally after a hidden passphrase prompt (CLI and TUI). Agent
  keys come from ssh-agent, the Windows OpenSSH agent or Pageant, and EGIDA picks the keys
  it offers itself. Remaining: certificates, keyboard-interactive, multi-hop ProxyJump,
  `~/.ssh/config` import and keyring.
- First-use SSH host keys: explicit fingerprint acceptance and safe `known_hosts`
  enrollment are implemented in the TUI and in `egida hostkeys add` (typed `yes` at a
  terminal, or a matching `--fingerprint`); CLI errors tell an unknown key from a changed
  one.
- `doas` elevation without a password (`permit nopass`), chosen when the host has no sudo.
  Remaining: `su`, and a doas password (OpenDoas reads it only from a terminal).
- Role detection, unauthenticated port scan, scoring, richer inventories.

## Phase 2 — audit catalogue

30–40 rules across SSH, accounts, sudo, sysctl, firewall, services, files, updates,
logging and mounts; HTML/JSON reports with score and branding.

- Done: SSH options and crypto, host-key and config permissions, kernel and network
  sysctl, account/sudoers/cron file permissions, sticky /tmp, world-writable files,
  shadowed passwords and password ageing, time sync, persistent logs, automatic
  updates, unneeded services, cleartext listeners and /tmp and /dev/shm mount options
  (51 rules).

## Phase 3 — apply mode

Typed fixes, verified backups on the server and locally, `CHANGES.md`, `rollback.sh`,
`manifest.json`, history and undo, anti-lockout protection and the system tests on VMs.

- Done: `egida apply ssh` / `egida apply undo`; write-operation list; handlers
  `file_permissions`, `sysctl`, `login_defs`; verify-or-undo per change; run record.
- Done: anti-lockout flow and the `sshd_option` handler (`sshd -t`, server-side
  watchdog, reload, new-connection test, guarded undo).
- Done: lab suite (`tests/system`) passing on Alpine 3.24 in an unprivileged LXC
  container (OpenRC): strict audit, apply/undo, refused new connection, real watchdog.
- Done: `service_state` handler (systemd and OpenRC; stop and disable a listed service,
  undo only what changed).
- Done: `mount_options` handler (remount `/tmp` or `/dev/shm` and edit its existing
  `/etc/fstab` entry; blocked when the path is not a separate mount or has no entry).
- Done: lab suite passing on Debian 13 in a KVM VM (systemd, root login): strict audit,
  apply/undo of `sysctl`, `login_defs` and `sshd_option` (every reversible fix had to
  apply), `systemd-run` watchdog, `ssh` unit reload, refused new connection, real
  watchdog restore (2026-12-22).
- Done: `service_state` on the same VM with avahi and cups installed. The first run
  found that systemd cancels stopping `avahi-daemon.socket` on its own while the service
  runs; a service's units are now stopped and disabled in one `systemctl` transaction.
- Done: lab suite passing on Fedora 45 Cloud in a KVM VM (systemd, SELinux enforcing,
  `sshd` unit, an admin user with password sudo) (2026-12-25). Its first changing run
  found that sudo, reusing its ticket within the connection, handed the password to the
  command, which wrote it into the files it changed; fixed in 0.2.3 (`sudo -n` first,
  `sudo -S -k` only when sudo asks). The changing tests now refuse bare metal.
- Done: `mount_options` on the same VM, with `/etc/fstab` entries added for `/tmp` and
  `/dev/shm` (Fedora mounts both without one, so the fix is blocked there by default):
  `noexec` applied, kept across a reboot and undone. The run found that
  `mount -o remount,<flags> <path>` also applies the fstab entry's options; since 0.2.5
  the remount names the source and repeats the live flags.

## Phase 4 — TUI and release

- Textual interface with the alexei-it theme: connection screen (key, agent or password,
  jump host, recent servers, inventory import) and audit screen (score, categories, rule
  table, live console, rule detail, report export, sudoers allowlist, fix plan preview).
- Done: apply mode in the TUI (sudo and SSH password prompts for the flow, simulation,
  plan with diffs, apply only the approved plan, run record and result).
- Done: undo in the TUI: the runs recorded for the host, "Deshacer ahora" after an apply;
  the only undo for password logins, which `egida apply undo` does not support.
- Done: apply and undo from the TUI against the Debian 13 lab VM (password login as root;
  `sysctl`, `login_defs`, `sshd_option` with anti-lockout, `service_state`).
- Done: CI on Linux, macOS and Windows (Python 3.12 and 3.13): ruff, mypy, pytest, and a
  wheel build that is installed clean and loads the catalogue it carries.
- Done: batch inventory audits in the CLI (`egida audit inventory`): a report per host
  and an `index.json` in `--report DIR`, a summary table, the batch's worst exit code,
  one host at a time when sudo may prompt.
- Done: packaging. The version has a single source, and a tag `v*` publishes a GitHub
  Release with the wheel, the sdist, PyInstaller binaries for Linux, macOS and Windows
  (each smoke-tested) and `SHA256SUMS`; pipx install documented.
- Done: `scripts/check.py` and `scripts/release.py` run the CI checks and build a
  release on a Windows machine with uv and WSL, for when GitHub Actions cannot run; the
  sdist and wheel they build are byte-identical to the CI's. No macOS binary without a
  Mac.
- Remaining: batch audits in the TUI; signed binaries and PyPI publication.
