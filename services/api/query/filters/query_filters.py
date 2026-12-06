"""Typed allowlisted filter grammar by resource (`UAD-E13-WP13-T01` / `#972`).

Standard library only (Python 3.12+). A flat module loaded by ``sys.path`` /
``importlib`` (no ``__init__.py``), so a full-repo pytest run never collides on
a bare ``filters`` module name.

- Filter names are allowlisted per grammar; an unknown filter fails clearly.
- UTC bounds (``observed_at`` / ``ingested_at``) accept ``after`` / ``before``
  operators and must be UTC timestamps; an inverted range is malformed.
- ``category``, ``status`` and ``source`` filters compose with the UTC bounds
  into a deterministic, sorted filter set.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

CONTRACT_VERSION = "1.0.0"

#: Operator suffixes recognized by the parser; per-filter support is enforced
#: by the grammar (so ``category_gt`` is ``unsupported_operator``, not unknown).
KNOWN_OPERATORS = ("after", "before", "eq", "ne", "gt", "gte", "lt", "lte", "in")

GRAMMAR = {
    "observed_at": {"type": "utc", "operators": ("after", "before")},
    "ingested_at": {"type": "utc", "operators": ("after", "before")},
    "category": {"type": "enum", "operators": ("eq",), "values": ("hardware", "software", "capability")},
    "status": {"type": "enum", "operators": ("eq",), "values": ("active", "stale", "deleted")},
    "source": {"type": "string", "operators": ("eq",)},
}


class FilterError(Exception):
    """Clear, coded filter rejection."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class ParsedFilter:
    name: str
    operator: str
    value: str


@dataclass(frozen=True)
class ParsedFilters:
    filters: tuple[ParsedFilter, ...]

    def to_dict(self) -> dict:
        return {
            "filters": [
                {"name": f.name, "operator": f.operator, "value": f.value}
                for f in self.filters
            ]
        }


def _valid_utc(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    if not (value.endswith("Z") or value.endswith("+00:00")):
        return False
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        datetime.fromisoformat(normalized)
        return True
    except ValueError:
        return False


def _parse_key(key: str) -> tuple[str, str]:
    """Split ``name_operator`` into (name, operator); bare names default to eq."""
    for operator in sorted(KNOWN_OPERATORS, key=len, reverse=True):
        if key.endswith("_" + operator):
            return key[: -(len(operator) + 1)], operator
    return key, "eq"


def parse_filters(params: dict) -> ParsedFilters:
    """Parse and validate query filters against the allowlisted grammar."""
    parsed: list[ParsedFilter] = []
    for key, value in params.items():
        if not isinstance(key, str) or not key:
            raise FilterError("invalid_filter", "filter key must be a non-empty string")
        name, operator = _parse_key(key)
        grammar = GRAMMAR.get(name)
        if grammar is None:
            raise FilterError("unknown_filter", f"unknown filter: {name!r}")
        if operator not in grammar["operators"]:
            raise FilterError(
                "unsupported_operator",
                f"unsupported operator {operator!r} for filter {name!r}",
            )

        if grammar["type"] == "utc":
            if not _valid_utc(value):
                raise FilterError(
                    "malformed_range",
                    f"filter {name!r} requires a UTC timestamp, got {value!r}",
                )
            value = str(value)
        elif grammar["type"] == "enum":
            if value not in grammar["values"]:
                raise FilterError(
                    "invalid_value",
                    f"filter {name!r} value {value!r} is not allowlisted",
                )
            value = str(value)
        else:  # string
            if not isinstance(value, str) or not value.strip():
                raise FilterError(
                    "invalid_value",
                    f"filter {name!r} value must be a non-empty string",
                )
            value = str(value)

        parsed.append(ParsedFilter(name=name, operator=operator, value=value))

    # UTC bounds: an inverted after/before range is malformed.
    by_name: dict[str, dict[str, str]] = {}
    for item in parsed:
        by_name.setdefault(item.name, {})[item.operator] = item.value
    for name in ("observed_at", "ingested_at"):
        bounds = by_name.get(name, {})
        if "after" in bounds and "before" in bounds:
            after = datetime.fromisoformat(bounds["after"].replace("Z", "+00:00"))
            before = datetime.fromisoformat(bounds["before"].replace("Z", "+00:00"))
            if after > before:
                raise FilterError("malformed_range", f"{name}: after is later than before")

    parsed.sort(key=lambda item: (item.name, item.operator))
    return ParsedFilters(filters=tuple(parsed))
