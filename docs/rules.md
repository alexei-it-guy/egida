# Writing rules

Rules live in `data/rules/*.yaml` (`schema: 2`). The loader validates the whole catalogue
at start-up: an unknown field, parser or operator, an invalid regex, a duplicate id or a
command outside the whitelist stops it with the file and rule at fault.

```yaml
schema: 2
rules:
  - id: ssh.root-login-disabled
    title: SSH root login is disabled
    description: Why this matters, in one or two sentences.
    category: ssh
    severity: high                  # critical | high | medium | low | info
    distributions: [debian, ubuntu, rhel, fedora, alpine]
    privilege: sudo                 # none | user | sudo | root
    optional: true                  # missing tool => NOT_APPLICABLE instead of ERROR
    check:
      command: sshd -T              # must match the whitelist
      if_missing: not_applicable    # no sshd binary => nothing to audit
      parse: key_value
      expect: {key: permitrootlogin, operator: equals, value: "no"}
      note: evaluated against the effective sshd configuration
      fallback:
        command: cat -- /etc/ssh/sshd_config
        parse: key_value
        expect: {key: permitrootlogin, operator: equals, value: "no"}
    remediation: What to change, in one sentence.
    references: [https://man.openbsd.org/sshd_config#PermitRootLogin]
    profiles: [essential, recommended, strict]
```

## Variants per family

`check` may be a list. The first variant whose `when` matches the target's `ID` or
`ID_LIKE` is used; a variant without `when` matches any target.

```yaml
check:
  - when: [debian, ubuntu]
    command: dpkg-query -W -f ${Status} -- auditd
    ok_exit_codes: [0, 1]
    expect: {operator: contains, value: install ok installed}
  - when: [rhel, fedora]
    command: rpm -q -- audit
    parse: exit_code
    expect: {operator: equals, value: 0}
```

## Check fields

| Field | Meaning |
| --- | --- |
| `command` | One whitelisted command (`egida.rules.whitelist`) |
| `parse` | `raw`, `first_line`, `lines`, `exit_code`, `key_value`, `table` |
| `args` | Parser options: `separator`, `columns`, `skip_header`, `keep_comments` |
| `expect` | `operator`, `value`, and `key` (key_value) or `where`/`field` (table); `missing: fail\|pass` |
| `ok_exit_codes` | Exit codes whose output is meaningful; default `[0]` |
| `not_applicable_exit_codes` | Exit codes meaning the control does not apply |
| `fallback` | Next check when the program is missing or the exit code is not OK |
| `if_missing` | `fallback` (default), `not_applicable`, or `manual` (no alternative tool exists: a human must check, e.g. filtering upstream) |
| `partial_exit_codes` | Exit codes of a command that ran but could not read everything: MANUAL with what was found, never PASS |
| `init` | `systemd` or `openrc`; another known init system gives NOT_APPLICABLE |
| `collect` | Evidence only; the result is MANUAL |
| `timeout` | Seconds the command may run; default 10, at most 300 |
| `note` | Shown as the result's limitation when this check produced it |

## Operators

Single values: `equals`, `not_equals`, `in`, `not_in`, `contains`, `not_contains`,
`regex`, `not_regex`, `numeric_gt`, `numeric_gte`, `numeric_lt`, `numeric_lte`,
`mode_within` (no permission bit beyond the given octal mode).

Lists (`lines`, or `table` with `field`): `contains`, `not_contains`, `all_in`, `any_in`,
`none_in`, `empty`, `not_empty`, `count_lte`, `count_gte`, `any_regex`, `none_regex`.

## Whitelist

Commands are matched token by token against templates with typed placeholders. Secret
files (`/etc/shadow`, `/etc/gshadow`, host and user private keys) can be inspected with
`stat` but never read with `cat`. Adding a template needs tests for what it must reject.

## Profiles

`profiles/*.yaml` can list `rules`, `select` every rule tagged with a name in its
`profiles` field, and `extends` another profile. Shipped: `essential`, `recommended`
(default), `strict`, plus `basic` (alias of `essential`) and `standard` (alias of `strict`)
for compatibility.

Rules that would break a legitimate role list it in `conflicts_with_roles` and stay out of
`recommended`: `network.ip-forwarding-disabled` is strict-only because routers, hypervisors,
container hosts and VPN gateways need forwarding.

## Fix metadata

`fix` names a typed handler and its parameters. `file_permissions`, `sysctl`,
`login_defs`, `service_state`, `mount_options` and `sshd_option` (through the anti-lockout
flow) are implemented (see `docs/architecture.md`, Apply mode); any other type is
listed as unsupported in the plan until its handler exists. Types in use:
`file_permissions` (path, mode), `sysctl` (key, value, persisted in `/etc/sysctl.d`),
`sshd_option` (option, value, written to `sshd_config`, always with `affects_ssh`),
`login_defs` (key, value in `/etc/login.defs`), `service_state` (unit, a name from
`operations.SERVICES`; state, only `disabled`) and
`mount_options` (path, `/tmp` or `/dev/shm`; add, some of `nosuid`, `nodev`, `noexec`,
applied now and in the path's existing `/etc/fstab` entry).

"Any of these daemons" rules (time sync, persistent logs, dnf-automatic) chain one
`systemctl is-active` per unit: every link but the last accepts only exit 0, so an inactive
or unknown unit moves on to the next, and the last link judges with its own `note`.

Mount rules read `findmnt -n -o TARGET,OPTIONS -T <path>` and require TARGET to be the
path itself: when `/tmp` is not its own mount, the root filesystem's options do not count.
Without findmnt (busybox) they fall back to `/proc/mounts`.

`filesystem.world-writable-files` scans the root filesystem with `find -xdev`; it needs
sudo, is strict-only and has a 120 s timeout.

SSH option rules read `sshd -T` (effective config) and fall back to `sshd_config` when it
fails; an unset option is judged by its OpenSSH default (`missing: pass` or `fail`). Cipher,
MAC and KEX defaults depend on the OpenSSH version, so their fallback is MANUAL.
