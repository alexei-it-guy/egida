import asyncio
import json
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from egida.cli.app import app
from egida.cli.batch import report_names
from egida.core.exceptions import TargetConnectionError
from egida.core.models import AuditTarget, InventoryTarget
from egida.execution.base import ExecutionResult, Executor
from tests.fakes import ASLR_COMMAND, FakeHost, make_rule, ok

INVENTORY = """targets:
  - {user: auditor, host: web01}
  - {user: auditor, host: web02, port: 2222}
  - {user: auditor, host: web03}
"""


def _cli(monkeypatch: Any, hosts: dict[str, Executor | None]) -> dict[str, int]:
    """Serve each host from ``hosts`` (None: unreachable); returns the peak concurrency."""
    cli = import_module("egida.cli.app")
    seen = {"active": 0, "peak": 0}

    class Tracked(Executor):
        remote = True
        host_key_fingerprint = None

        def __init__(self, inner: Executor) -> None:
            self.inner = inner
            seen["active"] += 1
            seen["peak"] = max(seen["peak"], seen["active"])

        async def run(
            self, command: str, *, timeout: float = 10.0, stdin: str | None = None
        ) -> ExecutionResult:
            await asyncio.sleep(0)  # let the other hosts' audits interleave
            return await self.inner.run(command, timeout=timeout, stdin=stdin)

        async def close(self) -> None:
            seen["active"] -= 1

    async def fake_connect(target: AuditTarget, **_kwargs: Any) -> Executor:
        host = hosts[target.host]
        if host is None:
            raise TargetConnectionError(f"could not connect to {target.host}")
        return Tracked(host)

    monkeypatch.setattr(cli, "connect", fake_connect)
    monkeypatch.setattr(cli, "_select_rules", lambda *_args: [make_rule("kernel.aslr")])
    return seen


def _aslr(value: str) -> FakeHost:
    return FakeHost({ASLR_COMMAND: ok(f"{value}\n")})


def _inventory(tmp_path: Path, text: str = INVENTORY) -> Path:
    path = tmp_path / "hosts.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_report_dir_holds_one_report_per_host_and_an_index(
    monkeypatch: Any, tmp_path: Path
) -> None:
    _cli(monkeypatch, {"web01": _aslr("2"), "web02": _aslr("0"), "web03": None})
    reports = tmp_path / "out"

    result = CliRunner().invoke(
        app,
        [
            "audit",
            "inventory",
            str(_inventory(tmp_path)),
            "--output",
            "html",
            "--report",
            str(reports),
        ],
    )

    assert result.exit_code == 2  # web03 was unreachable
    assert sorted(path.name for path in reports.iterdir()) == [
        "auditor@web01.html",
        "auditor@web02_2222.html",
        "index.json",
    ]
    index = json.loads((reports / "index.json").read_text(encoding="utf-8"))
    hosts = {host["target"]: host for host in index["hosts"]}
    assert index["exit_code"] == 2
    assert hosts["auditor@web01"]["score"] == 100
    assert hosts["auditor@web02:2222"]["counts"] == {"FAIL": 1}
    assert hosts["auditor@web02:2222"]["report"] == "auditor@web02_2222.html"
    assert hosts["auditor@web03"] == {
        "target": "auditor@web03",
        "status": "unreachable",
        "error": "could not connect to web03",
    }
    assert "unreachable: could not connect to web03" in result.output
    assert "Hosts: 3 | audited: 2 | unreachable: 1" in result.output


@pytest.mark.parametrize(
    ("web02", "code"), [("2", 0), ("0", 1)], ids=["all-pass", "a-control-fails"]
)
def test_exit_code_follows_the_worst_host(
    monkeypatch: Any, tmp_path: Path, web02: str, code: int
) -> None:
    _cli(monkeypatch, {"web01": _aslr("2"), "web02": _aslr(web02)})
    inventory = _inventory(
        tmp_path, "- {user: auditor, host: web01}\n- {user: auditor, host: web02}\n"
    )

    result = CliRunner().invoke(app, ["audit", "inventory", str(inventory), "--output", "text"])

    assert result.exit_code == code


def test_a_check_error_on_one_host_exits_2(monkeypatch: Any, tmp_path: Path) -> None:
    broken = FakeHost({ASLR_COMMAND: ExecutionResult(command="", return_code=126)})
    _cli(monkeypatch, {"web01": _aslr("0"), "web02": broken})
    inventory = _inventory(
        tmp_path, "- {user: auditor, host: web01}\n- {user: auditor, host: web02}\n"
    )

    result = CliRunner().invoke(app, ["audit", "inventory", str(inventory), "--output", "text"])

    assert result.exit_code == 2  # an ERROR outranks web01's FAIL


def test_json_on_stdout_stays_a_parseable_list(monkeypatch: Any, tmp_path: Path) -> None:
    _cli(monkeypatch, {"web01": _aslr("2"), "web02": _aslr("2"), "web03": None})

    # A narrow terminal must not wrap the JSON (Rich would, inside strings).
    result = CliRunner().invoke(
        app, ["audit", "inventory", str(_inventory(tmp_path))], env={"COLUMNS": "40"}
    )

    reports = json.loads(result.stdout)
    assert [item["target"]["host"] for item in reports] == ["web01", "web02"]
    assert "could not connect to web03" in result.stderr
    assert result.exit_code == 2


def test_text_cannot_go_to_report_files_and_a_file_is_not_a_report_dir(
    monkeypatch: Any, tmp_path: Path
) -> None:
    _cli(monkeypatch, {"web01": _aslr("2"), "web02": _aslr("2"), "web03": _aslr("2")})
    inventory = str(_inventory(tmp_path))
    taken = tmp_path / "taken"
    taken.write_text("", encoding="utf-8")

    text = CliRunner().invoke(
        app, ["audit", "inventory", inventory, "--output", "text", "--report", str(tmp_path)]
    )
    file = CliRunner().invoke(app, ["audit", "inventory", inventory, "--report", str(taken)])

    assert text.exit_code == 2 and "text output cannot be written" in text.output
    assert file.exit_code == 2 and "is not a directory" in file.output
    assert taken.read_text(encoding="utf-8") == ""


def test_sudo_prompts_audit_one_host_at_a_time(monkeypatch: Any, tmp_path: Path) -> None:
    seen = _cli(monkeypatch, {"web01": _aslr("2"), "web02": _aslr("2"), "web03": _aslr("2")})
    monkeypatch.setattr("getpass.getpass", lambda _prompt: "")  # cancel each prompt

    result = CliRunner().invoke(
        app,
        [
            "audit",
            "inventory",
            str(_inventory(tmp_path)),
            "--output",
            "text",
            "--authorize",
            "--workers",
            "4",
        ],
    )

    assert "auditing one host at a time" in result.output
    assert seen["peak"] == 1


def test_without_prompts_hosts_run_in_parallel(monkeypatch: Any, tmp_path: Path) -> None:
    seen = _cli(monkeypatch, {"web01": _aslr("2"), "web02": _aslr("2"), "web03": _aslr("2")})

    result = CliRunner().invoke(
        app,
        [
            "audit",
            "inventory",
            str(_inventory(tmp_path)),
            "--output",
            "text",
            "--authorize",
            "--non-interactive",
            "--workers",
            "4",
        ],
    )

    assert result.exit_code == 0
    assert seen["peak"] > 1


def test_report_names_are_distinct_and_safe() -> None:
    items = [
        InventoryTarget(user="a", host="web01"),
        InventoryTarget(user="a", host="WEB01"),
        InventoryTarget(user="a", host="fe80::1", port=2222),
        InventoryTarget(user="a", host="../etc"),
        InventoryTarget(user="index", host="x"),
    ]

    names = report_names(items, "json")

    assert names[:3] == ["a@web01.json", "a@WEB01-2.json", "a@fe80__1_2222.json"]
    assert "/" not in names[3] and ".." not in names[3]
    assert len({name.lower() for name in names}) == len(names)


def test_rules_show_prints_json_that_survives_a_narrow_terminal() -> None:
    result = CliRunner().invoke(
        app, ["rules", "show", "kernel.aslr-enabled"], env={"COLUMNS": "30"}
    )

    assert result.exit_code == 0
    assert json.loads(result.stdout)["id"] == "kernel.aslr-enabled"
