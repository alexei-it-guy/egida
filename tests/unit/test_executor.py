import sys

from egida.execution.local import LocalExecutor


async def test_local_executor_captures_output() -> None:
    result = await LocalExecutor().run(f'"{sys.executable}" -c print(42)')
    assert result.return_code == 0
    assert result.stdout.strip() == "42"


async def test_local_executor_reports_missing_program() -> None:
    result = await LocalExecutor().run("program-that-does-not-exist")
    assert result.return_code is None
    assert result.stderr
