# EGIDA development rules

EGIDA audits Linux servers over SSH and, in a separate mode, applies the hardening fixes
the user selects, with backups, rollback documentation and anti-lockout protection.

## Safety boundaries

- **Audit mode is read-only, enforced by the engine.** Rule checks may only run commands
  that match `egida.rules.whitelist`; the loader rejects anything else. Never widen the
  whitelist with a program or option that can write, delete, execute or reach the network.
- **Changes happen only in apply mode**, through typed fix handlers that back up, diff,
  apply, verify and undo. YAML never carries shell or Python; a free-form `script` fix is
  reserved for an explicit, opt-in advanced mode.
- **Never lock the user out.** Any change with `affects_ssh` goes through the anti-lockout
  flow (server-side rollback timer, new-connection test); neither the TUI nor the CLI may
  skip it.
- SSH validates host keys against known_hosts; unknown or changed keys are rejected unless
  the user explicitly accepts a shown fingerprint.
- Keep passwords, keys, tokens and unsanitized evidence out of logs, reports and files.
  Sudo passwords travel only on stdin.

## Results

- Progressive privilege: NONE/USER rules run first; SUDO/ROOT rules need explicit
  authorization, even for root accounts.
- Every result keeps its privilege level and distinguishes PASS, FAIL, MANUAL,
  NOT_APPLICABLE, NOT_CHECKED and ERROR. Only a completed command whose output does not
  meet `expect` may be FAIL; a missing tool or another init system is never FAIL.

## Code

- Python 3.12+, full type annotations, async I/O (`Executor.run` is a coroutine).
- Before merging: `ruff check .`, `ruff format --check .`, `mypy src`, `pytest`.
- New rules need a catalogue test on every family they support; new whitelist entries need
  security tests for what they must reject.
- Architectural changes need a short update to `docs/architecture.md`.
