# Architecture

One engine holds all the logic; the CLI and TUI are thin layers on top, and
nothing is installed on the audited server. The design document in the Linux Hardening
project describes the target system; this file describes what the code does today.

## Layers

| Layer | Modules | Role |
| --- | --- | --- |
| CLI | `cli/app.py` | Parses options, runs the async flow with `asyncio.run`, writes reports |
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
ProxyJump tunnel and no implicit `~/.ssh/config`. Each command uses its own channel, so
discovery and rules run concurrently through `gather_limited`, four at a time, below
OpenSSH's default `MaxSessions` of 10. Results keep the rule order.

Every command runs as `env LC_ALL=C LANG=C PATH=<fixed> <command>`. Privileged commands
become `env ... sudo -n -- <command>` (or `sudo -S -p ''` with the password on stdin), so a
sudoers allowlist can match the real command.

`ExecutionResult` separates a missing program (exit 127), a transport failure, a timeout,
a non-executable program (126) and a sudo refusal. None of them is ever FAIL.

## TUI

`egida tui` opens two screens on Textual's event loop; they call the orchestrator directly,
not the CLI.

- **Connection** (`tui/connect.py`): host, port, user, elevation mode, profile, jump host,
  authentication (key file, agent or masked password) and a table of recent servers and
  imported inventory targets. Connecting runs `enroll_unknown_host_keys` first, then opens
  an `AuditSession` (`tui/session.py`). "Probar conexión" connects, discovers and closes.
- **Audit** (`tui/audit.py`): a server bar with the steps Conexión → Exploración →
  Auditoría → Fixes → Aplicar → Informe, the score, a category tree, the rule table
  (status, severity, filter), a console with every command and its exit status, and the
  rule detail. `run_audit(..., facts=...)` reuses the discovery shown in the bar, and the
  open connection is reused for re-audits and profile changes.

`ConsoleExecutor` wraps the connection and reports each command line and exit status to
the console; output and stdin are never passed on. Rule selection and the fix plan are a
preview: apply mode is CLI-only for now, so "Aplicar" and "Simular" stay disabled. Reports and
the sudoers allowlist are written from dialogs, relative to the working directory. Recent
servers (host, user, port, OS, last audit, score; no credentials or key paths) are kept in
`recent-servers.json` next to EGIDA's `known_hosts`.

## Rules (schema v2)

A rule has metadata (id, severity, distributions, privilege, profiles, references) and one
or more check variants. A variant is a whitelisted `command`, a `parse` step, an `expect`
block, and optionally `when` (distribution IDs or ID_LIKE values), `fallback`,
`ok_exit_codes`, `not_applicable_exit_codes`, `if_missing`, `init`, `collect` and `note`.
See `docs/rules.md`.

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
non-interactive sudo, sudo with a password kept in memory and sent on stdin, or a NOPASSWD
sudoers allowlist printed by `egida privileges sudoers`.

## Apply mode

`egida apply ssh USER@HOST --rules ID,... | --profile NAME` runs one session
(`remediation/session.py`):

1. Discover the host and authorize once: root or full sudo (NOPASSWD or a password sent on
   stdin). The audit allowlist cannot write and is refused.
2. Re-run the selected rules and plan one change per FAIL (`plan_fixes`). A change is
   `ready`, `noop`, `blocked` or `unsupported`; `affects_ssh` blocks it before any handler
   runs, because the anti-lockout flow does not exist yet. The plan is a preview: managed
   files are read once and the diffs of several changes to one file stack.
3. Show the plan and ask (`--yes` for automation, `--dry-run` to stop here).
4. Apply each ready change in order (`apply_plan`). The handler's `prepare` reads the live
   host again and returns the write steps, the undo steps and the backups. After the steps,
   the rule's own audit check is evaluated; anything but PASS runs the undo steps
   (`rolled-back`). A failed step also runs the undo (`failed`); a failed undo is
   `undo-failed` and exits with code 3. One failure never stops later changes.
5. After every change, `RunRecorder` rewrites the run directory (app data `runs/<host>/<run
   id>/`): `manifest.json` with the undo steps, `CHANGES.md` with diffs, `rollback.sh`
   (newest first, run on the server as root) and `backups/` with the original content of
   rewritten files.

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

Files are rewritten through a staging copy (`cp -a` keeps owner, mode and SELinux
context, `tee` fills it from stdin, `mv -f` replaces the target), and backed up first into
`/var/backups/egida/<run id>/` (0700). `sshd_option`, `service_state` and `mount_options`
have no handler yet and are listed as unsupported.

