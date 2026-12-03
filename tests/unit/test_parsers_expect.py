import pytest

from egida.rules.expect import ExpectError, compare, select
from egida.rules.parsers import ParseError, parse

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "toor:x:0:0::/root:/bin/sh\n"
    "alice:x:1000:1000::/home/alice:/bin/bash\n"
)
COLUMNS = ["name", "password", "uid", "gid", "gecos", "home", "shell"]


def test_key_value_lowercases_keys_and_first_wins() -> None:
    value = parse("key_value", "# comment\nPermitRootLogin no\npermitrootlogin yes\n", 0, {})
    assert value == {"permitrootlogin": "no"}


def test_key_value_with_separator() -> None:
    assert parse("key_value", "a = 1\nb=2\n", 0, {"separator": "="}) == {"a": "1", "b": "2"}


def test_table_where_field_all_in() -> None:
    rows = parse("table", PASSWD, 0, {"separator": ":", "columns": COLUMNS})
    names = select(rows, key=None, where={"uid": 0}, field="name")
    assert names == ["root", "toor"]
    assert compare(names, "all_in", ["root"]) is False
    assert compare(["root"], "all_in", ["root"]) is True


def test_table_requires_columns() -> None:
    with pytest.raises(ParseError):
        parse("table", PASSWD, 0, {})


def test_exit_code_parser() -> None:
    assert parse("exit_code", "", 1, {}) == 1
    assert compare(1, "equals", 0) is False


@pytest.mark.parametrize(
    ("mode", "allowed", "expected"),
    [
        ("640", "640", True),
        ("600", "640", True),
        ("0", "640", True),
        ("644", "640", False),
        ("660", "640", False),
        ("4755", "755", False),
    ],
)
def test_mode_within(mode: str, allowed: str, expected: bool) -> None:
    assert compare(mode, "mode_within", allowed) is expected


@pytest.mark.parametrize(
    ("value", "operator", "expected", "result"),
    [
        ("10", "numeric_gte", "10", True),
        ("9", "numeric_gte", "10", False),
        ("abc", "numeric_lt", "10", False),
        ("active", "in", ["active", "running"], True),
        ("Status: active", "contains", "Status: active", True),
        ("table inet f { chain input { type filter hook input", "regex", "hook input", True),
        ("x", "not_regex", "^y", True),
    ],
)
def test_scalar_operators(value: str, operator: str, expected: object, result: bool) -> None:
    assert compare(value, operator, expected) is result


def test_list_operators() -> None:
    lines = ["-P INPUT DROP", "-P FORWARD ACCEPT"]
    assert compare(lines, "any_regex", ["^-P INPUT (DROP|REJECT)"]) is True
    assert compare(lines, "none_regex", ["ACCEPT"]) is False
    assert compare([], "empty", None) is True
    assert compare(lines, "count_lte", 1) is False


def test_operator_shape_mismatch_is_an_error() -> None:
    with pytest.raises(ExpectError):
        compare(["a"], "numeric_gt", 1)
    with pytest.raises(ExpectError):
        compare("a", "all_in", ["a"])
    with pytest.raises(ExpectError):
        select("text", key="x", where=None, field=None)
