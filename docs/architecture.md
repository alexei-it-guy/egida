# Architecture

The CLI delegates to application orchestration, which loads validated YAML rules and evaluates them through typed handlers. Executors are injected behind `Executor`, so local subprocesses and Paramiko SSH sessions share the same engine. Reporting is a pure serialization layer. Architectural changes must be justified here and reviewed for read-only and threat-model impact.

Handlers use fixed read-only executables and pass rule parameters as arguments; YAML cannot supply an executable or a shell pipeline. SSH sessions use the same engine through `Executor` and require a known-hosts file.

## Progressive privilege flow

`AuditScheduler` partitions rules by `required_privilege`. NONE and USER rules execute first through the existing executor. SUDO and ROOT rules become pending controls. `PrivilegeManager` detects effective UID and non-interactive sudo availability; it authorizes a session only after the caller explicitly selects `sudo-on-demand` and `--authorize`, including when the target account is already root. Authorized commands run directly as root or are wrapped with `sudo -n --`; no password is passed as a command-line argument. Denied or skipped controls remain `NOT_CHECKED` and are included in `pending_rules`.

`AuditStateManager` provides phase, pending-control, authorization, and partial-audit state for future resume support. `EvidenceRecord` and the result model preserve source, execution method, privilege level, timestamp, and sanitized output. The current CLI uses these models directly while keeping report generation local.

## Remote-first execution and discovery

`orchestrator.run_audit` owns the audit flow: it wraps the target executor in `EnvironmentExecutor`, runs `platform.discovery.discover`, builds the `PrivilegeManager` from the discovered UID, runs the scheduler, and assembles the report. The CLI only parses options, opens the executor with `orchestrator.connect`, and serializes the report.

Every command runs as `env LC_ALL=C LANG=C PATH=<fixed> <command>` so output is parsed the same way on any locale. Privileged commands become `env ... sudo -n -- <command>`: sudo is applied inside the environment prefix so a future restricted sudoers allowlist can match the real command, not `env`.

Discovery executes the fixed `DISCOVERY_COMMANDS` unprivileged on the target and produces `TargetFacts` (UID, user, `/etc/os-release`, kernel, architecture, init system, virtualization, package manager, known tools from one directory listing, verified host-key fingerprint). Discovery never raises; failures go to `discovery_errors` and unknown values stay `None`. The engine uses the facts to return `NOT_APPLICABLE` for unsupported distributions, to skip handlers whose tool is absent, to pick the first installed firewall backend, and to select an installed listener-inventory tool. The privilege level always comes from the target UID; an unknown remote UID is treated as `USER`.

SSH configuration checks first run the trusted `sshd -T` command to evaluate the effective
daemon configuration. `/etc/ssh/sshd_config` is a read-only fallback when `sshd -T` is absent
or fails. The fallback result is not presented as an effective-configuration result.

SSH targets may use one explicit `USER@HOST[:PORT]` ProxyJump host. The jump connection uses
the same known_hosts file and RejectPolicy, never forwarding an agent implicitly.

Package discovery identifies dpkg, RPM and APK tool inventory. Package handlers evaluate
Debian-family targets with `dpkg-query`, RPM-family targets with `rpm -q`, and Alpine targets
with `apk info --exists`; unsupported package managers return `NOT_APPLICABLE`.

`ExecutionResult` separates `command_missing`/exit 127 (tool unavailable), `transport_error` (connection or channel failure), `timed_out`, and exit 126 (not executable). Only a completed command whose output does not match can be `FAIL`; transport errors and timeouts are always `ERROR`. Evidence and error messages are sanitized before they enter a result, and `file_content` keeps only matching lines.

## Remote privilege (phase 3)

`PrivilegeManager` always talks to the audited host through the environment-wrapped executor, for local and SSH targets alike. Authorization methods, recorded per result (`execution_method`) and in the report (`authorization_method`, `authorization_detail`):

- `root`: the discovered target UID is 0; after explicit authorization, privileged rules run directly without sudo.
- `sudo-noninteractive`: `sudo -n -v` succeeds; commands run as `sudo -n -- <command>`.
- `sudo-password`: only in `sudo-on-demand` with `--authorize` and prompting allowed. The password is read on the workstation with `getpass`, validated with `sudo -S -p '' -v` over stdin, and discarded at once if `sudo -n -v` then succeeds (ticket reuse). Otherwise, as is usual over SSH where each channel is a new session, it stays in process memory until `close()` and each command runs as `sudo -S -p '' -- <command>` with the password on stdin.
- `sudoers-allowlist`: `restricted-administrator` mode. Requires a NOPASSWD entry (`sudo -n -l`), never prompts, and runs `sudo -n -- <command>`.

`SudoExecutor` marks sudo's own refusals (`privilege_denied`) and `sudo: …: command not found` (`command_missing`). The engine turns a refusal into `NOT_CHECKED` and the scheduler adds it to `pending_rules`, so a command outside the allowlist is never reported as `FAIL`. `Executor.run` accepts `stdin`; it is never stored in `ExecutionResult`.

`egida privileges sudoers` builds a `Cmnd_Alias` with the exact privileged commands of the selected profile (`engine.commands_for`), absolute paths taken from discovery (`TargetFacts.tool_paths`, via `--ssh`) or from Debian/Ubuntu defaults, sudoers-escaped arguments, and `Defaults!EGIDA_AUDIT !requiretty`. EGIDA only prints it; the administrator installs it with `visudo`.
