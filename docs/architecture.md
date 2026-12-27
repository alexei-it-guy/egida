# Architecture

One engine holds all the logic; the CLI and TUI are thin layers on top, and
nothing is installed on the audited server. The design document in the Linux Hardening
project describes the target system; this file describes what the code does today.

## Layers

| Layer | Modules | Role |
| --- | --- | --- |
| CLI | `cli/app.py`, `batch.py`, `hostkeys.py` | Parses options, runs the async flow with `asyncio.run`, writes reports; inventory batches; trusting new host keys |
| TUI | `tui/app.py`, `connect.py`, `audit.py`, `dialogs.py`, `session.py`, `theme.py` | Textual screens over the same orchestrator, in process |
| Orchestration | `core/orchestrator.py` | Connect, discover, schedule rules, assemble the report |
| Scheduling | `core/scheduler.py` | Unprivileged rules first, then authorized privileged rules |
| Engine | `core/engine.py` | Picks the check variant, walks its fallback chain, judges the output |
| Rules | `rules/whitelist.py`, `parsers.py`, `expect.py`, `loader.py`, `profiles.py`, `catalogue.py` | Catalogue schema v2; locating the data and selecting a profile |
| Scoring | `core/scoring.py` | 0-100 score from PASS/FAIL weighted by severity |
| Execution | `execution/local.py`, `ssh.py`, `base.py` | Async executors |
| Privileges | `privileges/manager.py`, `sudo.py`, `sudoers.py` | Authorization and sudo wrapping |
| Discovery | `platform/discovery.py` | Facts about the target before any rule runs |
| Reporting | `reporting/*` | JSON, Markdown, HTML and text output |
| Apply mode | `remediation/operations.py`, `handlers.py`, `engine.py`, `session.py`, `artifacts.py` | Typed fixes: plan, back up, apply, verify, undo, local record |

## Execution

`Executor.run(command, timeout, stdin)` is a coroutine. `LocalExecutor` uses asyncio
subprocesses without a shell. `SSHExecutor.connect()` opens an AsyncSSH connection with
EGIDA's persistent app-data `known_hosts` file by default (or a user-selected file),
validated line by line, no agent forwarding, keepalives, an optional `USER@HOST[:PORT]`
ProxyJump tunnel and no implicit `~/.ssh/config`. `ClientKeys.gather` picks the keys (the
`--key` file, then the agent's, then the default `~/.ssh/id_*` only with the agent and no
`--key`) and a `_KeyClient` hands them over; AsyncSSH gets `client_keys=None`, so it never
opens an agent or reads `~/.ssh` itself. A `--key` file is loaded locally with
`load_client_key` (`execution/ssh.py`) and passed as a decrypted key pair; an encrypted key
raises `KeyPassphraseError` until the right passphrase is given. The CLI asks for it in
`cli/keys.py` (up to three tries, never with `--non-interactive`); the TUI checks it with
`check_key_passphrase` before the host-key probe. Each command uses its own channel, so
discovery and rules run concurrently through `gather_limited`, four at a time, below
OpenSSH's default `MaxSessions` of 10. Results keep the rule order.

Every command runs as `env LC_ALL=C LANG=C PATH=<fixed> <command>`. Privileged commands
become `env ... sudo -n -- <command>`, so a sudoers allowlist can match the real command.
With a password, a command that `sudo -n` refuses for lack of one is run again as
`sudo -S -k -p '' -- <command>` with the password on stdin (`SudoExecutor`). On a host
whose discovery finds doas and no sudo, privileged commands become `env ... doas -n --
<command>` (`DoasExecutor`, `privileges/doas.py`), with no password path at all.

`ExecutionResult` separates a missing program (exit 127), a transport failure, a timeout,
a non-executable program (126) and a sudo refusal. None of them is ever FAIL.

## TUI

`egida tui` opens two screens on Textual's event loop; they call the orchestrator directly,
not the CLI.

- **Connection** (`tui/connect.py`): host, port, user, elevation mode, profile, jump host,
  authentication (key file with an optional masked passphrase, agent or masked password) and a table of recent servers and
  imported inventory targets. Connecting runs `enroll_unknown_host_keys` first, then opens
  an `AuditSession` (`tui/session.py`). "Probar conexión" connects, discovers and closes.
- **Audit** (`tui/audit.py`): a server bar with the steps Conexión → Exploración →
  Auditoría → Fixes → Aplicar → Informe, the score, a category tree, the rule table
  (status, severity, filter), a console with every command and its exit status, and the
  rule detail. `run_audit(..., facts=...)` reuses the discovery shown in the bar, and the
  open connection is reused for re-audits and profile changes.

`ConsoleExecutor` wraps the connection and reports each command line and exit status to
the console; output and stdin are never passed on, so every write apply mode makes shows up
there too.

Apply mode in the TUI calls the same `remediate` as `egida apply ssh`, on the open
connection (`AuditSession.plan` and `AuditSession.apply`):

1. The user marks failing rules; "Simular" (`d`) or "Plan de fixes" (`a`) first asks, in
   `ApplyAuthDialog`, for the sudo password (unless the login is root) and, with a password
   login and a rule that affects SSH, for the SSH password the new-connection test needs.
   Both live in an `ApplyCredentials` for this one flow; the session never keeps them.
2. The plan is computed on the host with full sudo and nothing is written. `PlanDialog`
   shows each change, its status, notes and diff as plain text; the simulation has no
   apply button.
3. "Aplicar" plans again and applies only if the new plan equals the approved one
   (`plan_signature`); otherwise nothing is applied and the new plan is shown for review.
4. The run is recorded where the CLI records it (`runs/<host>/<run id>/`), the result is
   shown with a "Deshacer ahora" button, and the rules are audited again.

Undo (`u`, or "Deshacer ahora" after an apply) lists the runs recorded on this workstation
for the host (`AuditSession.recorded_runs`), newest first, with the changes still live in
each. It asks for the same secrets as the apply flow (the SSH password only when a live
change affects SSH) and calls the same `undo` as `egida apply undo`: the host key must
match the run's, every step must pass `check_undo_steps`, and SSH changes are undone
through the anti-lockout flow. The run record is then rewritten, so an undone run offers
nothing more to undo. Reports and
the sudoers allowlist are written from dialogs, relative to the working directory. Recent
servers (host, user, port, OS, last audit, score; no credentials or key paths) are kept in
`recent-servers.json` next to EGIDA's `known_hosts`.

## Rules (schema v2)

A rule has metadata (id, severity, distributions, privilege, profiles, references) and one
or more check variants. A variant is a whitelisted `command`, a `parse` step, an `expect`
block, and optionally `when` (distribution IDs or ID_LIKE values), `fallback`,
`ok_exit_codes`, `not_applicable_exit_codes`, `if_missing`, `init`, `collect` and `note`.
See `docs/rules.md`.

`find_project_root` looks for `data/rules` and `profiles` in the working directory, then
in the source tree, then in `egida/_data/`, where the wheel carries the catalogue, the
profiles and the report templates (`force-include` in `pyproject.toml`).

The engine evaluates a rule as follows:

1. NOT_APPLICABLE if the target's distribution is not in `distributions`.
2. Choose the first variant whose `when` matches; none matching is NOT_APPLICABLE.
3. Walk the fallback chain: skip a check whose program is missing or whose exit code is not
   in `ok_exit_codes`; `if_missing: not_applicable` stops with NOT_APPLICABLE instead.
4. Transport errors, timeouts and exit 126 are ERROR; sudo refusals are NOT_CHECKED.
5. `collect: true` gives MANUAL with evidence; otherwise parse, select and compare.

Fields `fix`, `flags`, `preconditions` and `conflicts_with_roles` are validated and kept
for the remediation engine, which does not exist yet. Fix types in the catalogue:
`file_permissions`, `sysctl`, `sshd_option`, `login_defs`, `service_state` and `mount_options` (see `docs/rules.md`). Each
check carries its own `timeout` (default 10 s), passed to `Executor.run`.

## Discovery

`discover()` runs fixed unprivileged commands and returns `TargetFacts`: UID, user,
`/etc/os-release`, kernel, architecture, hostname, init system (systemd, OpenRC or other),
virtualization, package manager and the known tools found in the fixed PATH. Discovery
never raises; failures go to `discovery_errors`.

## Privileges

`PrivilegeManager` (async) authorizes privileged rules only in `sudo-on-demand` or
`restricted-administrator` mode with `--authorize`, also for root accounts. Methods: root,
non-interactive sudo, sudo with a password kept in memory and sent on stdin, a NOPASSWD
sudoers allowlist printed by `egida privileges sudoers`, or `doas -n` (`permit nopass`)
when the host has doas and no sudo.

## Apply mode

`egida apply ssh USER@HOST --rules ID,... | --profile NAME` runs one session
(`remediation/session.py`):

1. Discover the host and authorize once: root, full sudo (NOPASSWD or a password sent on
   stdin) or `doas -n` without a `cmd` limit. The audit allowlist cannot write and is
   refused.
2. Re-run the selected rules and plan one change per FAIL (`plan_fixes`). A change is
   `ready`, `noop`, `blocked` or `unsupported`. `affects_ssh` blocks it before the handler
   runs unless the handler guards SSH (only `sshd_option` does). The plan is a preview: managed
   files are read once and the diffs of several changes to one file stack.
3. Show the plan and ask (`--yes` for automation, `--dry-run` to stop here).
4. Apply each ready change in order (`apply_plan`). The handler's `prepare` reads the live
   host again and returns the write steps, the undo steps and the backups. After the steps,
   the rule's own audit check is evaluated; anything but PASS runs the undo steps
   (`rolled-back`). A failed step also runs the undo (`failed`); a failed undo is
   `undo-failed` and exits with code 3. A failed change never stops later changes; only
   a failed run record does (step 5).
5. After every change, `RunRecorder` rewrites the run directory (app data `runs/<host>/<run
   id>/`): `manifest.json` with the undo steps, `CHANGES.md` with diffs, `rollback.sh`
   (newest first, run on the server as root) and `backups/` with the original content of
   rewritten files. `check_record_dir` runs before planning an apply and before an undo, so
   an unwritable record stops the flow before the server is touched. A later write failure
   raises `RunRecordError`, which stops the apply before the next change and carries the
   run, so the CLI and the TUI still show each change's status (and the CLI keeps exit
   code 3 for a failed undo). After an undo, `RunRecorder.record_undo` reports which
   changes the undo reverted while the stale record still lists them as applied.

A step counts as a change only once it succeeds: every mutating operation is atomic, so a
failed one needs no undo. `sysctl` sets the kernel value before writing its file, so a
read-only `/proc/sys` (unprivileged containers) fails cleanly with nothing to undo.

`egida apply undo USER@HOST manifest.json` runs the recorded undo steps newest first, after
checking the host key matches and every step is an allowed undo operation on its own file
and run (`check_undo_steps`).

Handlers (`remediation/handlers.py`) validate their parameters, read through the audit
whitelist and write only through `remediation/operations.py`, a separate list of write
templates with typed placeholders:

| Type | Writes | Undo |
| --- | --- | --- |
| `file_permissions` | `chmod`; only removes bits (the sticky bit may be added); never touches setuid/setgid files | `chmod` back to the old mode |
| `sysctl` | `/etc/sysctl.d/99-zz-egida-hardening.conf` (sorted after the distribution's files) and `sysctl -w` | restore or remove the file, `sysctl -w` the old value |
| `login_defs` | `/etc/login.defs` | restore the backup |
| `sshd_option` | EGIDA's block at the top of `/etc/ssh/sshd_config`, guarded (below) | restore the backup and reload, guarded |
| `mount_options` | `mount -o remount,rw,<live flags>,<added> <source> <path>` now, then the options field of the path's `/etc/fstab` entry | restore the backup, remount with the flags the mount had |
| `service_state` | one `systemctl disable` and one `systemctl stop` with all the service's units (sockets, paths and the service in one transaction); OpenRC `rc-update del` per runlevel and `rc-service stop` | enable and start only the units it changed, re-add the runlevels |

Files are rewritten through a staging copy (`cp -a` keeps owner, mode and SELinux
context, `tee` fills it from stdin, `mv -f` replaces the target), and backed up first into
`/var/backups/egida/<run id>/` (0700).

`mount_options` only adds `nosuid`, `nodev` or `noexec`, and only to `/tmp` or `/dev/shm`
(`operations.MOUNT_POINTS`). The path must already be a separate mount with exactly one
`/etc/fstab` entry; otherwise the change is blocked, because mounting a new `/tmp` would
hide the files in it and break open sockets. Only the options field of that entry
changes. The remount runs first, so a container that refuses it fails with nothing to
undo. It names the source as well as the path, because `mount -o remount,<flags> <path>`
also applies the path's `/etc/fstab` options (on Fedora a mistyped `size=50` there shrank
`/tmp` to 4k). With both, mount(8) sets exactly the per-mount flags listed, so the live
`nosuid`, `nodev`, `noexec` and `nosymfollow` are repeated (`operations.REMOUNT_FLAGS`);
file system options such as a tmpfs `size` are left alone. A read-only mount is blocked.
Undo steps recorded by 0.2.x (`mount -o remount,<opposites> <path>`) stay allowed so those
runs can still be undone. systemd notices the edited `/etc/fstab` at the next `daemon-reload` or boot; the
live mount already has the flags.

`service_state` acts only on the services in `operations.SERVICES` (avahi-daemon, cups,
rpcbind), with their systemd units and OpenRC name fixed in code: a rule can name a
service but never a unit, so sshd, networking or logging can never be stopped. Only
`enabled` units are disabled (static and masked ones are left as they are), and the
manifest check refuses an undo step that starts or enables a unit outside the change's
own service.

### Anti-lockout (`remediation/lockout.py`)

sshd keeps the first value it reads, so `sshd_option` writes a managed `# BEGIN EGIDA` block
at the very top of `sshd_config`: it wins over later lines and over `sshd_config.d` drop-ins
(cloud-init's included), and is global because it precedes every `Match`. A change that
affects SSH runs only through `run_guarded`; without a guard it fails, and without a
new-connection test (`Login.reconnect`) it is blocked at plan time.

1. Back up, stage, and validate the staged file with `sshd -t -f`; a rejected file never
   goes live.
2. Write the watchdog (`NN-watchdog.sh` in the run's backup directory, generated from a
   fixed template and validated operations) and start it outside the SSH session:
   `systemd-run --unit egida-watchdog-<run>-NN --collect` or OpenRC's
   `start-stop-daemon --background` with its own pidfile (without one it matches any
   running `/bin/sh` and refuses to start). After `--rollback-seconds` (default 120, 30–900) it
   restores the backup and reloads sshd unless `NN-confirmed` exists.
3. Activate (`mv -f`) and reload sshd (`ssh` or `sshd` unit, or `rc-service sshd reload`);
   open sessions survive a reload.
4. Open a brand-new SSH connection from the workstation with the same target, key/agent
   and host-key checks, and run `id -u`. An encrypted key's passphrase is kept in memory for
   the run (the TUI asks for it in the apply dialog, next to the sudo password).
5. Re-run the rule, write the marker, and read the live file back: if the watchdog got
   there first, the change counts as rolled back. EGIDA does not confirm with less than
   15 s left; it undoes instead of racing the timer.

Any failure after step 3 is undone over the open connection and the watchdog is stood
down; if the undo fails, the marker is not written and the watchdog restores the file on
its own (`undo-failed`, exit code 3). The plan also refuses changes that would lock out
the login EGIDA is using (`PermitRootLogin no` while logged in as root,
`PasswordAuthentication no` with password authentication).

`egida apply undo` guards SSH changes the same way: the live file is copied to
`NN-undo-…` as the watchdog's restore copy, and if the new connection fails after the
undo, the change is put back and stays `applied`.

