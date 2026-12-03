"""Comparison of a parsed value against a rule's ``expect`` block."""

import re
from decimal import Decimal, InvalidOperation
from typing import Any

from egida.rules.parsers import ParsedValue

SCALAR_OPERATORS = frozenset(
    {
        "equals",
        "not_equals",
        "in",
        "not_in",
        "contains",
        "not_contains",
        "regex",
        "not_regex",
        "numeric_gt",
        "numeric_gte",
        "numeric_lt",
        "numeric_lte",
        "mode_within",
    }
)
LIST_OPERATORS = frozenset(
    {
        "contains",
        "not_contains",
        "all_in",
        "any_in",
        "none_in",
        "empty",
        "not_empty",
        "count_lte",
        "count_gte",
        "any_regex",
        "none_regex",
    }
)
OPERATORS = SCALAR_OPERATORS | LIST_OPERATORS
REGEX_OPERATORS = frozenset({"regex", "not_regex", "any_regex", "none_regex"})

Selected = str | int | list[str] | list[dict[str, str]] | dict[str, str] | None


class ExpectError(ValueError):
    """The expectation cannot be applied to this value (a rule authoring error)."""


def _values(expected: Any) -> list[str]:
    if expected is None:
        return []
    if isinstance(expected, list):
        return [str(item) for item in expected]
    return [str(expected)]


def select(
    value: ParsedValue, *, key: str | None, where: dict[str, Any] | None, field: str | None
) -> Selected:
    """Narrow the parsed value to what the rule asserts on; ``None`` means not present."""
    if key is not None:
        if not isinstance(value, dict):
            raise ExpectError("expect.key needs a key_value parser")
        return value.get(key.lower())
    if where is not None or field is not None:
        if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
            raise ExpectError("expect.where/field need a table parser")
        rows: list[dict[str, str]] = [row for row in value if isinstance(row, dict)]
        if where:
            rows = [row for row in rows if all(row.get(k) == str(v) for k, v in where.items())]
        if field is not None:
            return [row.get(field, "") for row in rows]
        return rows
    return value


def _numeric(actual: object, operator: str, expected: list[str]) -> bool:
    try:
        number = Decimal(str(actual).strip())
        limits = [Decimal(item) for item in expected]
    except (InvalidOperation, ValueError):
        return False
    if operator == "numeric_gt":
        return any(number > limit for limit in limits)
    if operator == "numeric_gte":
        return any(number >= limit for limit in limits)
    if operator == "numeric_lt":
        return any(number < limit for limit in limits)
    return any(number <= limit for limit in limits)


def _mode_within(actual: object, expected: list[str]) -> bool:
    """True when ``actual`` grants no permission bit beyond the allowed octal mode."""
    try:
        mode = int(str(actual).strip(), 8)
        allowed = int(expected[0], 8)
    except (ValueError, IndexError):
        return False
    return mode & ~allowed & 0o7777 == 0


def _scalar(actual: str | int, operator: str, expected: list[str]) -> bool:
    text = str(actual)
    if operator in {"equals", "in"}:
        return text in expected
    if operator in {"not_equals", "not_in"}:
        return text not in expected
    if operator == "contains":
        return any(item in text for item in expected)
    if operator == "not_contains":
        return all(item not in text for item in expected)
    if operator == "regex":
        return any(re.search(item, text, re.MULTILINE) for item in expected)
    if operator == "not_regex":
        return not any(re.search(item, text, re.MULTILINE) for item in expected)
    if operator == "mode_within":
        return _mode_within(text, expected)
    return _numeric(text, operator, expected)


def _list(actual: list[str], operator: str, expected: list[str]) -> bool:
    if operator == "contains":
        return all(item in actual for item in expected)
    if operator == "not_contains":
        return all(item not in actual for item in expected)
    if operator == "all_in":
        return all(item in expected for item in actual)
    if operator == "any_in":
        return any(item in expected for item in actual)
    if operator == "none_in":
        return not any(item in expected for item in actual)
    if operator == "empty":
        return not actual
    if operator == "not_empty":
        return bool(actual)
    if operator == "count_lte":
        return len(actual) <= int(expected[0])
    if operator == "count_gte":
        return len(actual) >= int(expected[0])
    if operator == "any_regex":
        return any(re.search(p, item) for p in expected for item in actual)
    return not any(re.search(p, item) for p in expected for item in actual)


def compare(selected: Selected, operator: str, expected: Any) -> bool:
    values = _values(expected)
    if isinstance(selected, list):
        if operator not in LIST_OPERATORS:
            raise ExpectError(f"operator {operator} cannot be applied to a list")
        items = [item if isinstance(item, str) else " ".join(item.values()) for item in selected]
        return _list(items, operator, values)
    if isinstance(selected, dict):
        raise ExpectError("a key_value result needs expect.key")
    if selected is None:
        raise ExpectError("nothing selected")
    if operator not in SCALAR_OPERATORS:
        raise ExpectError(f"operator {operator} cannot be applied to a single value")
    return _scalar(selected, operator, values)
