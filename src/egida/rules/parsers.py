"""Registered output parsers.

A parser turns the output of one whitelisted command into a value that ``expect`` can
compare: a string, an integer, a list of strings, a mapping, or a list of mappings.
Parsers never execute anything.
"""

from collections.abc import Callable
from typing import Any

ParsedValue = str | int | list[str] | dict[str, str] | list[dict[str, str]]
Parser = Callable[[str, int | None, dict[str, Any]], ParsedValue]


class ParseError(ValueError):
    """The output did not have the shape the parser expects."""


def _content_lines(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            lines.append(line)
    return lines


def parse_raw(stdout: str, _code: int | None, _args: dict[str, Any]) -> ParsedValue:
    return stdout.strip()


def parse_first_line(stdout: str, _code: int | None, _args: dict[str, Any]) -> ParsedValue:
    lines = stdout.strip().splitlines()
    return lines[0].strip() if lines else ""


def parse_lines(stdout: str, _code: int | None, args: dict[str, Any]) -> ParsedValue:
    if args.get("keep_comments"):
        return [line.strip() for line in stdout.splitlines() if line.strip()]
    return _content_lines(stdout)


def parse_exit_code(_stdout: str, code: int | None, _args: dict[str, Any]) -> ParsedValue:
    if code is None:
        raise ParseError("command returned no exit status")
    return code


def parse_key_value(stdout: str, _code: int | None, args: dict[str, Any]) -> ParsedValue:
    """``key value`` or ``key=value`` lines; keys are lower-cased, the first one wins.

    The first-wins rule matches how sshd reads its configuration.
    """
    separator = args.get("separator")
    values: dict[str, str] = {}
    for line in _content_lines(stdout):
        if separator:
            if separator not in line:
                continue
            key, value = line.split(str(separator), 1)
        else:
            parts = line.split(None, 1)
            key, value = parts[0], parts[1] if len(parts) > 1 else ""
        values.setdefault(key.strip().lower(), value.strip())
    return values


def parse_table(stdout: str, _code: int | None, args: dict[str, Any]) -> ParsedValue:
    """Rows split by ``separator`` (default: whitespace) into named ``columns``."""
    columns = args.get("columns")
    if not isinstance(columns, list) or not columns:
        raise ParseError("table parser requires a list of columns")
    separator = args.get("separator")
    skip = int(args.get("skip_header", 0))
    rows: list[dict[str, str]] = []
    for line in _content_lines(stdout)[skip:]:
        if separator:
            fields = line.split(str(separator), len(columns) - 1)
        else:
            fields = line.split(None, len(columns) - 1)
        rows.append({str(name): value for name, value in zip(columns, fields, strict=False)})
    return rows


PARSERS: dict[str, Parser] = {
    "raw": parse_raw,
    "first_line": parse_first_line,
    "lines": parse_lines,
    "exit_code": parse_exit_code,
    "key_value": parse_key_value,
    "table": parse_table,
}


def parse(name: str, stdout: str, code: int | None, args: dict[str, Any]) -> ParsedValue:
    try:
        parser = PARSERS[name]
    except KeyError as exc:
        raise ParseError(f"unknown parser: {name}") from exc
    return parser(stdout, code, args)
