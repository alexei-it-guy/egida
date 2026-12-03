# Development

Use Python 3.12+, install `.[dev]`, and run `pytest`, `ruff check .`, and `mypy src`. New checks require a handler test, YAML example, documentation, and explicit read-only review.

CLI exit codes are `0` for no FAIL/ERROR, `1` when a control fails, and `2` when an execution or configuration error prevents verification.

For progressive audits, use `egida audit local --privilege-mode standard-user` for discovery only, or `egida audit local --privilege-mode sudo-on-demand --authorize` to authorize pending SUDO checks after the initial phase. Tests must cover both the authorized and skipped paths.
