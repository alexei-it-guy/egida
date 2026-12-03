# EGIDA development rules

- Version 1.x is strictly read-only. Never add remediation or target mutation.
- YAML rules may select only registered, typed handlers; never execute shell or Python.
- SSH must validate known host keys and reject unknown hosts by default.
- Keep credentials and private key material out of logs and reports.
- Changes to architecture require a short update to `docs/architecture.md`.
- Use full type annotations, focused tests, Ruff, mypy, and pytest before merging.
- Progressive privilege must execute NONE/USER rules first and require explicit authorization for SUDO/ROOT rules.
- Every result must preserve its privilege level and distinguish NOT_CHECKED, NOT_APPLICABLE, ERROR, and FAIL.
- Never persist sudo passwords, SSH credentials, or unsanitized sensitive evidence.
