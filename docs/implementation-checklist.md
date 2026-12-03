# EGIDA implementation checklist

Last verified: 2026-12-02

## Foundation

- [x] Python 3.12 package structure and Typer CLI.
- [x] Local Linux audit execution with fixed read-only commands.
- [x] SSH execution through Paramiko.
- [x] Mandatory known-hosts verification and host-key fingerprint reporting.
- [x] Fixed locale and PATH for command execution.
- [x] Sanitized evidence and reports.
- [x] Read-only architecture; no remediation is applied.
- [x] JSON, Markdown, HTML and text report outputs.
- [x] Basic and standard profiles.

## Discovery and platform support

- [x] Target UID, user and kernel discovery.
- [x] `/etc/os-release` and distribution ID parsing.
- [x] Distribution `ID_LIKE` matching.
- [x] Architecture, hostname, init system and virtualization discovery.
- [x] Fixed tool inventory and absolute tool paths.
- [x] Debian-family package manager discovery.
- [x] RPM-family package manager discovery.
- [x] APK package manager discovery.
- [x] Fedora/RHEL-family distribution profiles and dedicated audit rules.
- [x] APK package query and Alpine standard-profile rule.
- [x] APK query and standard profile validated end-to-end on Alpine with explicit ROOT authorization.
- [x] RPM package discovery facts tested by unit tests.
- [x] RPM package query and Fedora dedicated rules tested end-to-end.
- [ ] Additional RPM-family integration coverage for AlmaLinux or RHEL.

## Rules and evaluation

- [x] YAML rule loading and validation.
- [x] Registered typed handlers only.
- [x] Arbitrary shell and command check types rejected.
- [x] File existence, permissions and content handlers.
- [x] Service, sysctl and trusted-command handlers.
- [x] `ssh_config` handler.
- [x] Optional capability handling as `NOT_APPLICABLE`.
- [x] Missing required tools remain `ERROR`, never `FAIL`.
- [x] Typed operators: equals, contains, exclusions, regex and numeric comparisons.
- [x] Collection-only rule type.
- [x] Debian packages checked through `dpkg-query`.
- [x] RPM packages checked through `rpm -q`.
- [x] APK packages checked through `apk info --exists`.
- [ ] Typed collection schema for reusable evidence records.
- [ ] Additional rule types beyond the current handler set.

## SSH configuration

- [x] Preferred effective configuration through registered `sshd -T`.
- [x] Read-only fallback to `/etc/ssh/sshd_config`.
- [x] Missing or failed `sshd -T` fallback covered by tests.
- [ ] Validate effective SSH output across OpenSSH versions and distributions.

## Privileges

- [x] NONE, USER, SUDO and ROOT privilege levels.
- [x] Standard-user mode without automatic elevation.
- [x] Explicit sudo-on-demand authorization.
- [x] SUDO/ROOT checks require explicit authorization, including for root SSH accounts.
- [x] Alpine non-root SSH audit runs USER checks and defers SUDO checks until authorization.
- [x] Alpine SSH sudo-password authorization and privileged checks validated end-to-end.
- [x] Hidden password prompt and password-on-stdin behavior.
- [x] Restricted-administrator allowlist mode.
- [x] Sudo refusal mapped to `NOT_CHECKED`.
- [x] Sudoers allowlist generation.
- [x] Absolute discovered tool paths in allowlists.
- [ ] Remote sudo allowlist integration tests across real distributions.

## Result semantics

- [x] PASS, FAIL, WARNING, ERROR, NOT_APPLICABLE and NOT_CHECKED statuses.
- [x] Privilege level preserved by every result.
- [x] Transport errors and timeouts reported as `ERROR`.
- [x] Exit 126 and 127 handled as execution errors.
- [x] Coverage and pending-rule reporting.
- [ ] Resume support through `AuditStateManager`.

## Quality

- [x] Focused unit and security tests.
- [x] Pytest suite passing.
- [x] Ruff suite passing.
- [x] mypy strict validation passing.
- [x] Real SSH integration against Ubuntu 24.04 WSL.
- [x] Real SSH integration against Fedora 45 WSL.
- [ ] Docker-based SSH integration tests.

## Remaining roadmap

- [x] SSH inventory with `ProxyJump`.
- [x] Parallel SSH host auditing.
- [x] Real Ubuntu 24.04 and Fedora 45 WSL SSH coverage.
- [ ] Additional RPM-family integration coverage for AlmaLinux or RHEL.
- [ ] Remediation remains intentionally out of scope.
