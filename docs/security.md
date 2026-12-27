# Security model

## Audit mode is read-only

Audit checks may only run commands that match the whitelist in `egida.rules.whitelist`.
The loader rejects any other command before a connection is opened, and the engine
refuses it again at run time. Commands are tokenized and never passed to a shell; locale
and PATH are fixed. Secret files can be stat'ed but not read. YAML is loaded with
`safe_load`.

Changes to targets only happen in apply mode (`egida apply`), never during an audit.

## Apply mode

- Only typed handlers write, and every write step must match the separate apply list in
  `egida.remediation.operations`. Only `/etc/login.defs` and EGIDA's own sysctl file can be
  rewritten; backups go to a per-run directory under `/var/backups/egida`. Modes can only
  be tightened (the sticky bit may be added), setuid/setgid bits are never set and files
  carrying them are not touched. One-way kernel switches (`kernel.modules_disabled`...)
  are refused because they cannot be undone.
- Nothing is written before the plan is shown and confirmed (`--yes` for automation;
  `--non-interactive` without `--yes` applies nothing).
- Every change is verified by re-running its rule and undone unless it passes.
- Changes flagged `affects_ssh` only run through the anti-lockout flow: `sshd -t` on the
  staged file, a server-side watchdog that restores the previous configuration unless
  confirmed, a reload, and a brand-new SSH connection before confirming. Fix types without
  that flow are blocked before their handler runs; without a new-connection test every SSH
  change is blocked. Neither the CLI nor any option can skip it, and undoing an SSH change
  is guarded the same way. The watchdog script comes from a fixed template; recorded undo
  steps can never arm a watchdog, confirm a change or write content.
- File content travels on stdin and is not stored in the manifest. With a sudo password,
  stdin carries the password line first; sudo consumes it and the command reads the rest.
- The run directory (manifest, CHANGES.md, rollback.sh, local backups) is private to the
  user. Backups hold configuration files only; secret files are only ever chmod'ed.
  EGIDA's local folders are created 0700 on Linux and macOS. On Windows the first folder
  EGIDA creates is created (`CreateDirectoryW`, in one step) with a protected ACL that
  grants exactly the current user, SYSTEM and Administrators, by SID; everything inside
  inherits it, so a `--runs-dir` or `--known-hosts` outside `%LOCALAPPDATA%` is private too. Mode 0700
  is not used there: Python 3.13+ turns it into an owner-only ACL that a folder created by
  an elevated program inside it would lock the user out of. If the ACL cannot be built, no
  folder is created and the operation fails. Folders that already exist keep their ACL.
- An apply or undo first checks that it can write its run record, and stops before
  touching the server if it cannot. If the record fails later, the apply stops before
  the next change, every change's status is still shown and the error says which changes
  are on the server and where their server-side backups are; after an undo it says which
  changes were reverted although the record still lists them.
  `egida apply undo` checks the host key and re-validates every recorded step, so an edited
  manifest cannot run other commands or touch other files.

## Results never overstate

A missing tool, another init system or an unsupported distribution is NOT_APPLICABLE or
ERROR, never FAIL. Transport errors and timeouts are ERROR. A command refused by sudo is
NOT_CHECKED. Evidence-only rules are MANUAL.

## SSH

AsyncSSH uses EGIDA's persistent, per-user `known_hosts` store by default. It is stored in
the platform's application-data directory (Windows: `%LOCALAPPDATA%\EGIDA`; macOS:
`~/Library/Application Support/EGIDA`; Linux: `$XDG_DATA_HOME/egida`, falling back to
`~/.local/share/egida`). `--known-hosts` can select another file to isolate trust scopes.
The file is validated line by line (AsyncSSH silently skips bad lines), unknown hosts and
changed keys are rejected, and the verified SHA256 fingerprint is recorded in the report.
Agent forwarding is never requested, and `~/.ssh/config` is not read implicitly. A
ProxyJump host is verified against the same store.

EGIDA chooses the keys it offers; AsyncSSH is told to read neither an agent nor `~/.ssh`.
In order: the `--key` file; with the agent allowed, the agent's keys (`SSH_AUTH_SOCK`, or
on Windows Pageant or the OpenSSH Authentication Agent); and, only with the agent allowed
and no `--key`, the unencrypted `~/.ssh/id_ed25519`, `id_ecdsa` and `id_rsa`, as OpenSSH
would. `--no-agent`, the TUI key mode and the TUI password mode never contact an agent
(before 0.2.7, on Windows, `--no-agent` and the password mode still reached it) and offer
no default file. With nothing to offer and no password, EGIDA stops before connecting.
The agent connection is closed as soon as the logins are done.

An encrypted private key (`--key`, or the TUI key field) is decrypted on the workstation
before any connection: EGIDA asks for its passphrase with a hidden prompt (`getpass` in the
CLI, a masked field in the TUI), checks it locally, and hands AsyncSSH only the decrypted
key object. The passphrase is never sent to a server, written to disk, logged or put in a
report; it stays in memory only while it is needed (including the anti-lockout new
connection test) and is then dropped. `--non-interactive` never prompts: an encrypted key
is an operational error there, so load it into an SSH agent instead. OpenSSH-format
encrypted keys need `bcrypt`, which EGIDA installs and bundles.

Before a TUI SSH audit, EGIDA probes the target (and ProxyJump, when configured) without
offering credentials. When keys are already stored for the host, the probe asks only for
those key types, as a real connection does, so a server with several host keys (Ed25519,
ECDSA, RSA) is not mistaken for one whose key changed. For a genuinely unknown key, the TUI displays its SHA256 fingerprint
and requires explicit acceptance before saving it. Verify the fingerprint through a trusted
channel before accepting. A changed or revoked key is rejected and never replaced
automatically; the user must select a separate trust file or explicitly update the stored
entry after independent verification. Cancelling leaves the trust store unchanged and
sends no credentials.

From the command line, `egida hostkeys add USER@HOST` does the same probe (and checks the
ProxyJump key first), prints the fingerprint with the server file to compare it against,
and saves the key only when the user types `yes` at an interactive terminal. Without a
terminal it refuses, unless `--fingerprint` gives the expected SHA256 fingerprint
obtained out of band; then the key is saved only if it matches, and only the target, never
its jump host, is vouched for that way. A piped "yes" is never accepted. The other CLI
commands never accept a key: their error says whether the key is unknown (and how to add
it) or differs from the stored one, which may be an interception and is never replaced.

The TUI accepts a masked SSH password when password authentication is selected. It is
passed straight to AsyncSSH, cleared from the form once connected, and never stored, put
in a command line, report, console or the recent-servers file. A target password is never
reused for a ProxyJump host. The connection flow handles every exception itself, because
Textual's crash screen prints local variables. Audits in the TUI never ask for a sudo
password: privileged rules run only with NOPASSWD sudo or the restricted allowlist.

Apply mode in the TUI asks, in a masked field, for the sudo password, and with a password
login and a change that affects SSH, for the SSH password the anti-lockout new-connection
test needs. Both are held in an `ApplyCredentials` (whose repr hides them) for that one
plan-and-apply flow, travel only on stdin (sudo) or to AsyncSSH (the probe connection),
and are dropped when the flow ends; the calls that use them handle every exception, so
the crash screen never shows them. Nothing is applied unless the plan computed just
before applying equals the one the user approved.

The TUI console shows each command line and its exit status, never command output (which
may hold unsanitized evidence) or stdin. Server-provided text is rendered as plain text,
never as markup.

## Privileges

Standard-user mode never elevates, even for root accounts. `sudo-on-demand --authorize`
runs privileged rules after all unprivileged ones. A sudo password is read with `getpass`,
sent only on the channel's stdin, never placed in a command line, result, log or report,
and dropped by `PrivilegeManager.close()`. Each privileged command is first tried with
`sudo -n`; the password is sent only when sudo refuses that for lack of one (it then has
run nothing), and with `sudo -S -k -p ''`: `-k` ignores a cached ticket, so sudo always
reads the password line itself and only the rest of stdin reaches the command. Without
it, a sudo that reuses its ticket within the SSH connection (Fedora) reads nothing, and
the password reached the command: up to 0.2.2, `tee` wrote it as the first line of the
files apply mode rewrites (`/etc/login.defs`, the sysctl file) and of their server-side
backups. Python cannot guarantee
that the string is wiped from memory. For production, prefer `restricted-administrator`
with the allowlist printed by `egida privileges sudoers`.

A host with doas and no sudo (Alpine) elevates with `doas -n` only. OpenDoas reads a
password from a terminal, never from stdin, and EGIDA opens no terminal on the audited
host, so a doas password is never asked for or sent: a doas.conf that needs one leaves
privileged rules NOT_CHECKED and says which rule to add (`permit nopass USER as root`).
Apply mode also requires that doas is not limited to some commands (`cmd`): it checks
`doas -n -- /bin/sh -c true` before planning. `restricted-administrator` needs a sudoers
allowlist, so it is unavailable with doas.

## Secrets

Evidence is sanitized: private keys, `password=`/`token=` assignments and crypt(3) hashes
are redacted. Lab credentials belong in the git-ignored `.env`; `.env.example` documents
the variables without values.
