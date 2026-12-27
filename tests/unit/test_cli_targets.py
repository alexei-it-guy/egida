"""USER@HOST[:PORT] targets on the command line."""

from importlib import import_module
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from egida.cli.app import _ssh_target, app
from egida.core.models import AuditTarget

KNOWN_HOSTS = Path("known_hosts")


def target(text: str, port: int | None = None) -> AuditTarget:
    return _ssh_target(text, KNOWN_HOSTS, None, port, 10.0)


@pytest.mark.parametrize(
    ("text", "user", "host", "port"),
    [
        ("root@web01", "root", "web01", 22),
        ("root@web01:2222", "root", "web01", 2222),
        ("root@192.168.1.5:2222", "root", "192.168.1.5", 2222),
        ("root@[2001:db8::5]:2222", "root", "2001:db8::5", 2222),
        ("root@[2001:db8::5]", "root", "2001:db8::5", 22),
        ("root@2001:db8::5", "root", "2001:db8::5", 22),
        ("admin@corp.example@web01:2222", "admin@corp.example", "web01", 2222),
    ],
)
def test_the_port_can_be_part_of_the_target(text: str, user: str, host: str, port: int) -> None:
    parsed = target(text)
    assert (parsed.user, parsed.host, parsed.port) == (user, host, port)


def test_port_option_still_works_and_may_repeat_the_target_port() -> None:
    assert target("root@web01", port=2200).port == 2200
    assert target("root@web01:2200", port=2200).port == 2200


def test_two_different_ports_are_refused() -> None:
    with pytest.raises(typer.BadParameter, match="port 2222 but --port is 2200"):
        target("root@web01:2222", port=2200)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("web01", "USER@HOST"),
        ("@web01", "USER@HOST"),
        ("root@", "USER@HOST"),
        ("root@web01:", "port"),
        ("root@web01:ssh", "port"),
        ("root@web01:0", "port"),
        ("root@web01:65536", "port"),
        ("root@:22", "not a valid host"),
        ("root@[2001:db8::5", "IPV6"),
        ("root@[2001:db8::5]2222", "IPV6"),
        ("root@[]:22", "IPV6"),
        ("root@web 01", "not a valid host"),
    ],
)
def test_malformed_targets_are_refused(text: str, message: str) -> None:
    with pytest.raises(typer.BadParameter, match=message):
        target(text)


def test_audit_ssh_connects_to_the_port_in_the_target(monkeypatch: Any) -> None:
    received: list[AuditTarget] = []
    monkeypatch.setattr(
        import_module("egida.cli.app"),
        "_run_audit",
        lambda audit_target, *_args, **_kwargs: received.append(audit_target),
    )
    result = CliRunner().invoke(app, ["audit", "ssh", "root@127.0.0.1:2222"])
    assert result.exit_code == 0, result.output
    assert (received[0].host, received[0].port) == ("127.0.0.1", 2222)


def test_audit_ssh_reports_a_bad_port_as_a_usage_error() -> None:
    result = CliRunner().invoke(app, ["audit", "ssh", "root@127.0.0.1:ssh"])
    assert result.exit_code == 2
    assert "must be a number" in result.output


def test_hostkeys_add_takes_the_port_from_the_target(monkeypatch: Any) -> None:
    hostkeys = import_module("egida.cli.hostkeys")
    received: dict[str, Any] = {}

    async def enroll(**kwargs: Any) -> list[Any]:
        received.update(kwargs)
        return []

    monkeypatch.setattr(hostkeys, "enroll_unknown_host_keys", enroll)
    result = CliRunner().invoke(
        app, ["hostkeys", "add", "root@[2001:db8::5]:2222", "--fingerprint", "SHA256:x"]
    )
    assert (received["host"], received["port"]) == ("2001:db8::5", 2222), result.output


def test_hostkeys_add_refuses_two_different_ports() -> None:
    result = CliRunner().invoke(
        app, ["hostkeys", "add", "web01:2222", "--port", "22", "--fingerprint", "SHA256:x"]
    )
    assert result.exit_code == 2
    assert "give only one" in result.output
