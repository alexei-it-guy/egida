import sys

from egida.execution.local import LocalExecutor


def test_local_executor_captures_output() -> None:
    result = LocalExecutor().run(f'"{sys.executable}" -c print(42)')
    assert result.return_code == 0
    assert result.stdout.strip() == "42"


def test_local_executor_reports_missing_program() -> None:
    result = LocalExecutor().run("program-that-does-not-exist")
    assert result.return_code is None
    assert result.stderr
