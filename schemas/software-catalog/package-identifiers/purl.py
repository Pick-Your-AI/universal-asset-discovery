"""Strict Package URL (purl) parser and canonicalizer for UAD software_catalog.

Contract pinned to the purl specification at
https://github.com/package-url/purl-spec, file purl-specification.md,
commit 18fd3e395dda53c00bc8b11fe481666dc7b3807a.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

PURL_SPEC_PIN = "18fd3e395dda53c00bc8b11fe481666dc7b3807a"

TYPE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$")
PERCENT_OK_RE = re.compile(r"^[A-Za-z0-9._~-]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9._~-]*)*$")
VERSION_OK_RE = re.compile(r"^[A-Za-z0-9.+_~-]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9.+_~-]*)*$")
QUALIFIER_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")

# purl type definitions that require a version component (pinned type registry).
REQUIRED_VERSION_TYPES = {"deb", "rpm"}


class PurlError(ValueError):
    """Parse failure carrying a stable refusal reason code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _check_encoded(value: str, what: str) -> None:
    if not PERCENT_OK_RE.fullmatch(value):
        raise PurlError(f"invalid_percent_escape_in_{what}")


def _decode(value: str) -> str:
    return unquote(value)


def parse_purl(purl: str) -> dict[str, Any]:
    """Parse a purl into raw and decoded components.

    Case is preserved for type-independent components (name, namespace, version,
    qualifier values, subpath); the scheme and type are normalized to lowercase.
    Missing qualifiers remain absent: nothing is copied from another package.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        raise PurlError("invalid_scheme")
    rest = purl[4:]

    subpath_raw: list[str] | None = None
    subpath: list[str] | None = None
    if "#" in rest:
        rest, subpath_part = rest.split("#", 1)
        subpath_raw = subpath_part.split("/") if subpath_part else []
        for segment in subpath_raw:
            _check_encoded(segment, "subpath")
        subpath = [_decode(segment) for segment in subpath_raw]

    qualifiers_raw: dict[str, str] = {}
    qualifiers: dict[str, str] = {}
    if "?" in rest:
        rest, qualifier_part = rest.split("?", 1)
        for pair in qualifier_part.split("&"):
            key, sep, value = pair.partition("=")
            if not sep:
                raise PurlError("invalid_qualifier")
            if not QUALIFIER_KEY_RE.fullmatch(key):
                raise PurlError("invalid_qualifier_key")
            _check_encoded(value, "qualifier")
            qualifiers_raw[key] = value
            qualifiers[key] = _decode(value)

    if "@" in rest:
        path_part, version_raw = rest.split("@", 1)
        # '+' appears unencoded in practice for SemVer build metadata; the purl
        # grammar otherwise requires percent-encoding of reserved characters.
        if not VERSION_OK_RE.fullmatch(version_raw):
            raise PurlError("invalid_percent_escape_in_version")
        version = _decode(version_raw)
    else:
        path_part = rest
        version_raw = None
        version = None

    segments = path_part.split("/")
    if not segments or segments[0] == "":
        raise PurlError("invalid_type")
    type_raw = segments[0]
    if not TYPE_RE.fullmatch(type_raw):
        raise PurlError("invalid_type")

    if len(segments) < 2 or segments[-1] == "":
        raise PurlError("missing_name")
    name_raw = segments[-1]
    _check_encoded(name_raw, "name")
    namespace_raw = segments[1:-1] if len(segments) > 2 else None
    if namespace_raw is not None:
        for segment in namespace_raw:
            if segment == "":
                raise PurlError("invalid_namespace")
            _check_encoded(segment, "namespace")

    purl_type = type_raw.lower()
    if version_raw is None and purl_type in REQUIRED_VERSION_TYPES:
        raise PurlError("missing_required_version")

    return {
        "purl_raw": purl,
        "type": purl_type,
        "namespace_raw": namespace_raw,
        "namespace": [_decode(s) for s in namespace_raw] if namespace_raw else None,
        "name_raw": name_raw,
        "name": _decode(name_raw),
        "version_raw": version_raw,
        "version": version,
        "qualifiers_raw": qualifiers_raw,
        "qualifiers": qualifiers,
        "subpath_raw": subpath_raw,
        "subpath": subpath,
    }


def canonical_purl(purl: str) -> str:
    """Reconstruct the canonical purl string from raw components.

    Case is preserved exactly as received (case is significant); qualifiers are
    ordered by key; the scheme and type are lowercase. Re-parsing the canonical
    string yields identical components (round-trip invariant).
    """
    parsed = parse_purl(purl)
    out = "pkg:" + parsed["type"]
    if parsed["namespace_raw"]:
        out += "/" + "/".join(parsed["namespace_raw"])
    out += "/" + parsed["name_raw"]
    if parsed["version_raw"] is not None:
        out += "@" + parsed["version_raw"]
    if parsed["qualifiers_raw"]:
        ordered = sorted(parsed["qualifiers_raw"].items())
        out += "?" + "&".join(f"{key}={value}" for key, value in ordered)
    if parsed["subpath_raw"]:
        out += "#" + "/".join(parsed["subpath_raw"])
    return out
