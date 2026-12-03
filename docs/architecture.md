# Architecture

One engine holds all the logic; the CLI (and later the TUI) are thin layers on top, and
nothing is installed on the audited server. The design document in the Linux Hardening
project describes the target system; this file describes what the code does today.

## Layers

| Layer | Modules | Role |
| --- | --- | --- |
| CLI | `cli/app.py` | Parses options, runs the async flow with `asyncio.run`, writes reports |
| Orchestration | `core/orchestrator.py` | Connect, discover, schedule rules, assemble the report |
| Scheduling | `core/scheduler.py` | Unprivileged rules first, then authorized privileged rules |
| Engine | `core/engine.py` | Picks the check variant, walks its fallback chain, judges the output |
| Rules | `rules/whitelist.py`, `parsers.py`, `expect.py`, `loader.py`, `profiles.py` | Catalogue schema v2 |
| Execution | `execution/local.py`, `ssh.py`, `base.py` | Async executors |
| Privileges | `privileges/manager.py`, `sudo.py`, `sudoers.py` | Authorization and sudo wrapping |
| Discovery | `platform/discovery.py` | Facts about the target before any rule runs |
| Reporting | `reporting/*` | JSON, Markdown, HTML and text output |

## Execution

`Executor.run(command, timeout, stdin)` is a coroutine. `LocalExecutor` uses asyncio
subprocesses without a shell. `SSHExecutor.connect()` opens an AsyncSSH connection with the
known_hosts file (validated line by line), no agent forwarding, keepalives, an optional
`USER@HOST[:PORT]` ProxyJump tunnel and no implicit `~/.ssh/config`. Each command uses its
own channel, so discovery and rules run concurrently through `gather_limited`, four at a
time, below OpenSSH's default `MaxSessions` of 10. Results keep the rule order.

Every command runs as `env LC_ALL=C LANG=C PATH=<fixed> <command>`. Privileged commands
become `env ... sudo -n -- <command>` (or `sudo -S -p ''` with the password on stdin), so a
sudoers allowlist can match the real command.

`ExecutionResult` separates a missing program (exit 127), a transport failure, a timeout,
a non-executable program (126) and a sudo refusal. None of them is ever FAIL.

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
for the remediation engine, which does not exist yet.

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
