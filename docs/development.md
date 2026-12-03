# Development

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy src && pytest
```

Tests use pytest-asyncio in auto mode, so `async def test_...` works without markers.
`tests/fakes.py` provides `FakeHost` (a scripted remote host behind the `Executor`
interface) and `make_rule`. SSH protocol tests run an in-process AsyncSSH server; no
network or real host is needed.

New rules need a catalogue test on each family they support (`tests/unit/test_catalogue.py`).
New whitelist templates need cases in `tests/security/test_whitelist.py` for what they must
reject.

CLI exit codes: `0` no FAIL/ERROR, `1` a control failed, `2` an execution or configuration
error prevented verification.
