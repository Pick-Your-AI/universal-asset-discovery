"""Passive BOINC ``<get_host_info>`` host metadata normalization contract.

Parses an allowlisted ``<host_info>`` reply into typed, source-evidenced host
claims. Privacy-gated identifiers (``host_cpid``, ``domain_name``, ``ip_addr``)
are never exported, redaction sentinels become ``null``, absent fields become
``null``, and byte values are preserved exactly (no floating-point rounding).
Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
import xml.etree.ElementTree as ET

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

# Privacy-gated <host_info> fields that must never reach catalogs. The
# normalizer drops them and reports their presence for audit.
PRIVACY_GATED_FIELDS = frozenset({"host_cpid", "domain_name", "ip_addr"})

# Values that signal the source deliberately withheld a field. Matched
# case-insensitively after stripping whitespace.
REDACTION_SENTINELS = frozenset({"REDACTED", "[REDACTED]", "REDACT", "<REDACTED/>", "N/A"})


@dataclass(frozen=True)
class HostClaim:
    """One normalized, source-evidenced host metadata assertion."""

    field: str
    value: int | float | str | tuple[str, ...] | None
    unit: str | None
    source_field: str
    source_value: str | None


@dataclass(frozen=True)
class HostMetadata:
    """Normalized ``<host_info>`` result."""

    claims: tuple[HostClaim, ...]
    excluded_fields: tuple[str, ...]
    redacted_fields: tuple[str, ...]
    source: str

    def claim(self, field: str) -> HostClaim | None:
        for candidate in self.claims:
            if candidate.field == field:
                return candidate
        return None


def _is_redacted(text: str) -> bool:
    return text.strip().upper() in REDACTION_SENTINELS


def _parse_string(text: str | None) -> str | None:
    if text is None:
        return None
    value = text.strip()
    return value or None


def _parse_int(text: str | None) -> int | None:
    if text is None:
        return None
    value = text.strip()
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _parse_float(text: str | None) -> float | None:
    if text is None:
        return None
    value = text.strip()
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _parse_bytes(text: str | None) -> int | None:
    """Parse a BOINC byte/double field into an exact integer when possible."""
    if text is None:
        return None
    value = text.strip()
    if not value:
        return None
    # Integer literals are preserved exactly (arbitrary magnitude).
    try:
        return int(value)
    except ValueError:
        pass
    try:
        parsed = float(value)
    except ValueError:
        return None
    # Integral floats (e.g. "34359738368.0") round-trip exactly for BOINC's
    # double range; non-integral byte values are rejected as invalid.
    return int(parsed) if parsed.is_integer() else None


# (xml_field, normalized_field, unit, parser)
_STRING_SPECS = (
    ("os_name", "os_name", None, _parse_string),
    ("os_version", "os_version", None, _parse_string),
    ("p_vendor", "cpu_vendor", None, _parse_string),
    ("p_model", "cpu_model", None, _parse_string),
    ("p_features", "cpu_features", None, _parse_string),
)
_COUNT_SPECS = (("p_ncpus", "logical_processors", "count", _parse_int),)
_FLOAT_SPECS = (
    ("p_fpops", "cpu_fpops", "flops", _parse_float),
    ("p_iops", "cpu_iops", "iops", _parse_float),
)
_TIMESTAMP_SPECS = (("p_calculated", "benchmark_calculated", "unix_seconds", _parse_string),)
_BYTES_SPECS = (
    ("m_nbytes", "memory_bytes", "bytes", _parse_bytes),
    ("m_swap", "swap_bytes", "bytes", _parse_bytes),
    ("m_cache", "cache_bytes", "bytes", _parse_bytes),
    ("d_total", "disk_total_bytes", "bytes", _parse_bytes),
    ("d_free", "disk_free_bytes", "bytes", _parse_bytes),
)

_ALL_SPECS = _STRING_SPECS + _COUNT_SPECS + _FLOAT_SPECS + _TIMESTAMP_SPECS + _BYTES_SPECS
_ALLOWLISTED_FIELDS = frozenset(spec[0] for spec in _ALL_SPECS)


def _child_text(host_info: ET.Element, xml_field: str) -> str | None:
    child = host_info.find(xml_field)
    if child is None:
        return None
    return child.text


def _coprocessor_types(host_info: ET.Element) -> tuple[str, ...] | None:
    coprocs = host_info.find("coprocs")
    if coprocs is None:
        return None
    return tuple(child.tag for child in coprocs if child.tag.strip())


def normalize_host_info(xml_text: str) -> HostMetadata:
    """Normalize an allowlisted ``<host_info>`` reply into typed host claims.

    Accepts either a bare ``<host_info>...</host_info>`` fragment or a full
    ``<boinc_gui_rpc_reply>`` envelope, with or without the trailing ``ETX``
    (``0x03``) frame terminator.
    """
    source = xml_text.strip().rstrip("\x03").strip()
    root = ET.fromstring(source)
    host_info = root if root.tag == "host_info" else root.find("host_info")
    if host_info is None:
        raise ValueError("no <host_info> element in GUI RPC reply")

    present = {child.tag for child in host_info}
    excluded = tuple(field for field in sorted(PRIVACY_GATED_FIELDS & present))
    redacted: list[str] = []
    claims: list[HostClaim] = []

    for xml_field, normalized_field, unit, parser in _ALL_SPECS:
        raw = _child_text(host_info, xml_field)
        if raw is None or not raw.strip():
            claims.append(
                HostClaim(
                    field=normalized_field,
                    value=None,
                    unit=unit,
                    source_field=xml_field,
                    source_value=None,
                )
            )
            continue
        if _is_redacted(raw):
            redacted.append(xml_field)
            claims.append(
                HostClaim(
                    field=normalized_field,
                    value=None,
                    unit=unit,
                    source_field=xml_field,
                    source_value=None,
                )
            )
            continue
        claims.append(
            HostClaim(
                field=normalized_field,
                value=parser(raw),
                unit=unit,
                source_field=xml_field,
                source_value=raw.strip(),
            )
        )

    claims.append(
        HostClaim(
            field="coprocessors",
            value=_coprocessor_types(host_info),
            unit=None,
            source_field="coprocs",
            source_value=_child_text(host_info, "coprocs"),
        )
    )

    return HostMetadata(
        claims=tuple(claims),
        excluded_fields=excluded,
        redacted_fields=tuple(redacted),
        source=source,
    )
