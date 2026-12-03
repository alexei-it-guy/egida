# Rules

Rules are YAML data validated as `AuditRule`. They declare a registered check type and parameters. `command_output` may only use a `command_key` present in the engine's trusted command registry; arbitrary shell text is invalid.

Optional capabilities can set `optional: true`. If the relevant daemon or tool is absent, the engine returns `NOT_APPLICABLE`, not `FAIL`. SSH controls read `/etc/ssh/sshd_config`; firewall detection tries UFW, nftables, and iptables in that order using registered commands only.

Rules may declare `required_privilege: NONE`, `USER`, `SUDO`, or `ROOT`. The loader also accepts the structured `check: {type: ..., ...}` and `remediation: {description: ...}` shape from the architecture specification and normalizes it to the existing internal model. Remediation text is descriptive only; EGIDA never applies it.

Typed evaluation operators are declared with `operator`: `contains`, `equals`, `not_contains`,
`not_equals`, `in`, `not_in`, `regex`, `numeric_gt`, `numeric_gte`, `numeric_lt`, or
`numeric_lte`. The default remains `contains` for backward compatibility. Regex operators use
the output only and never execute an expression as a shell command.

`check_type: collection` runs a registered `command_key` or reads a fixed file path and stores
only sanitized evidence. Collection rules make no PASS/FAIL compliance assertion.

`ssh_config` checks prefer `sshd -T`, which resolves the effective daemon configuration,
including defaults and applicable `Include`/`Match` directives. It falls back to reading
`/etc/ssh/sshd_config` only if `sshd -T` is unavailable or fails.

Listening-port collection uses `ss -lntu` and falls back to `netstat -lntu` when `ss` is absent.

Package checks use `dpkg-query` on Debian-family targets, `rpm -q` on RPM targets, and
`apk info --exists` on Alpine targets. The standard profile includes Fedora/RHEL-family checks
for Firewalld and the `audit` RPM, plus an optional Alpine check for the OpenSSH server package.
Shared read-only controls declare support for Debian/Ubuntu, Fedora/RHEL, and Alpine where their
semantics apply. Service checks are `NOT_APPLICABLE` when discovery confirms the host is not
using systemd.
