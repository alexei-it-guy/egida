# Security model

## Audit mode is read-only

Audit checks may only run commands that match the whitelist in `egida.rules.whitelist`.
The loader rejects any other command before a connection is opened, and the engine
refuses it again at run time. Commands are tokenized and never passed to a shell; locale
and PATH are fixed. Secret files can be stat'ed but not read. YAML is loaded with
`safe_load`.

Changes to targets will only happen in apply mode, through typed fix handlers with backup,
diff, verification and rollback, and with anti-lockout protection for anything that
affects SSH. That mode is not implemented yet.

## Results never overstate

A missing tool, another init system or an unsupported distribution is NOT_APPLICABLE or
ERROR, never FAIL. Transport errors and timeouts are ERROR. A command refused by sudo is
NOT_CHECKED. Evidence-only rules are MANUAL.

## SSH

AsyncSSH with `~/.ssh/known_hosts` by default. The file is validated line by line (AsyncSSH
silently skips bad lines), unknown hosts and changed keys are rejected, and the verified
SHA256 fingerprint is recorded in the report. Agent forwarding is never requested,
`--no-agent` disables agent keys, and `~/.ssh/config` is not read implicitly. A ProxyJump
host is verified against the same known_hosts file.

## Privileges

Standard-user mode never elevates, even for root accounts. `sudo-on-demand --authorize`
runs privileged rules after all unprivileged ones. A sudo password is read with `getpass`,
sent only on the channel's stdin (`sudo -S -p ''`), never placed in a command line,
result, log or report, and dropped by `PrivilegeManager.close()`. Python cannot guarantee
that the string is wiped from memory. For production, prefer `restricted-administrator`
with the allowlist printed by `egida privileges sudoers`.

## Secrets

Evidence is sanitized: private keys, `password=`/`token=` assignments and crypt(3) hashes
are redacted. Lab credentials belong in the git-ignored `.env`; `.env.example` documents
the variables without values.
