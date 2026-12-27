# EGIDA

EGIDA audits Linux servers (Debian/Ubuntu, RHEL family, Alpine) over SSH from Linux, macOS or Windows and stores reports on the administrator workstation. Audits are read-only: checks run whitelisted read-only commands, and progressive privilege audits with the current user first, then asks for explicit sudo authorization only for pending controls. `egida apply` fixes the failing rules you select (file permissions, kernel parameters, password ageing, sshd options) after showing the plan: each change is backed up, verified by re-running its rule and undone automatically if it does not pass, and every run leaves `manifest.json`, `CHANGES.md` and `rollback.sh`. SSH changes go through an anti-lockout flow: the new `sshd_config` is checked with `sshd -t`, a watchdog on the server restores the previous one after `--rollback-seconds` (default 120) unless EGIDA confirms, and EGIDA only confirms after a brand-new SSH connection succeeds.

## Installation

Each [GitHub release](https://github.com/alexei-it-guy/egida/releases) carries a wheel, an
sdist, standalone binaries for Linux x86_64 (glibc 2.35 or newer), macOS arm64 and
Windows x86_64, and `SHA256SUMS`. The wheel needs Python 3.12 or newer; pipx keeps it in
its own environment:

```bash
pipx install ./egida-0.2.7-py3-none-any.whl
pipx install git+https://github.com/alexei-it-guy/egida.git    # the latest main
```

A binary needs nothing else installed: check it against `SHA256SUMS`, make it executable
(`chmod +x egida-0.2.7-linux-x86_64`) and run it. The binaries are not signed, so macOS
Gatekeeper and Windows SmartScreen warn on first run.

For development, from a checkout:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
egida --help
egida version
egida tui
egida system info
egida audit local
egida rules list
egida rules show kernel.aslr-enabled
egida audit local --profile essential --output text
egida audit ssh user@example.org --output html --report audit.html
egida audit ssh user@example.org --known-hosts ./known_hosts --no-agent --output text
egida audit ssh user@example.org --output text   # keys from ssh-agent or Pageant, then ~/.ssh/id_*
egida hostkeys add user@example.org          # show the fingerprint, trust it on "yes"
egida audit ssh admin@[2001:db8::5]:2222 --output text   # USER@HOST:PORT, or --port
egida audit local --privilege-mode sudo-on-demand --authorize
egida audit ssh auditor@web01 --privilege-mode sudo-on-demand --authorize --output text
egida privileges sudoers --ssh auditor@web01 --output egida-audit.sudoers
egida audit ssh auditor@web01 --privilege-mode restricted-administrator --authorize --non-interactive
egida audit inventory hosts.yaml --output html --report reports/ --workers 8
```

`egida audit inventory` audits every target of a YAML inventory (a list of `user`,
`host`, optional `port` and `proxy_jump`, bare or under `targets:`) in parallel. With
`--report DIR` each host gets a report in the `--output` format plus an `index.json`
with its score, counts or connection error; the command ends with a table per host and
the worst exit code of the batch, an unreachable host counting as 2. When sudo may prompt
(`--authorize` without `--non-interactive`), hosts are audited one at a time and each asks
for its own password.

SSH host-key checking is mandatory: EGIDA's persistent app-data `known_hosts` store is used by default (override with `--known-hosts`), unknown hosts require explicit fingerprint acceptance (in the TUI, or with `egida hostkeys add USER@HOST`), changed keys are rejected, and verified fingerprints are recorded in reports. Before any rule runs, EGIDA discovers the remote distribution, kernel, UID, and installed tools; rules for other distributions, other init systems or missing tools are `NOT_APPLICABLE` or `ERROR`, never `FAIL`; evidence-only rules are `MANUAL`. Exit codes are designed for automation: 0 means no FAIL/ERROR, 1 means a failed control, and 2 means an operational error. See `docs/` for architecture, security, development, rules, and roadmap.

`egida tui` opens the terminal interface: a connection screen (key file, with a masked passphrase
when it is encrypted, SSH agent or a masked password, none of them stored; jump host; recent servers and inventory import)
and an audit screen with the score, categories, rule results, a live console of the
commands run, rule details, report export and the sudoers allowlist. Failing rules can be
marked, simulated (the plan and diffs, computed on the server without changes) and applied
with the same backups, verification and anti-lockout flow as `egida apply`, and undone
from the list of recorded runs (`u`) or with `egida apply undo`:

```
egida apply ssh admin@web01 --rules kernel.kptr-restricted,users.password-max-days --dry-run
egida apply ssh admin@web01 --profile recommended
egida apply undo admin@web01 ~/.local/share/egida/runs/web01/<run id>/manifest.json
```

## Progressive privilege

The standard-user mode never requests credentials and never runs SUDO/ROOT rules, even when the SSH account is root. `sudo-on-demand` evaluates all unprivileged checks first, reports pending SUDO/ROOT rules, and only authorizes them when `--authorize` is supplied. This explicit authorization is also required when the target account is already root. Missing tools and unavailable optional capabilities are `NOT_APPLICABLE`; denied authorization is `NOT_CHECKED`, never PASS. Passwords are read through a hidden terminal prompt only when non-interactive sudo is unavailable and are not stored or reported.

Over SSH the sudo password is sent only on the channel's stdin and kept in memory for the audit at most. For production servers prefer `restricted-administrator`: generate the allowlist with `egida privileges sudoers`, review it, install it with `visudo`, and audit without any password. Commands sudo refuses are `NOT_CHECKED`.
