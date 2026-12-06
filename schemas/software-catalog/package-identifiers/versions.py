"""Ecosystem-aware version comparison for UAD software_catalog.

Each ecosystem keeps its own ordering rules. There is no global coercion to
SemVer: an unparseable version stays explicit with state ``unparseable``,
ecosystems without an ordering rule are ``opaque`` (equality only), and the
raw release version string is always preserved alongside the comparison state.
"""

from __future__ import annotations

import re
from typing import Any

VALID_ECOSYSTEMS = {"deb", "rpm", "pep440", "semver", "msi", "brew", "macos_bundle"}
OPAQUE_ECOSYSTEMS = {"brew", "macos_bundle"}


def compare_versions(ecosystem: str, version_a: str, version_b: str) -> dict[str, Any]:
    """Compare two raw version strings under one ecosystem's rules.

    Returns ``{state, result}`` where state is ``comparable``, ``opaque`` or
    ``unparseable`` and result is -1, 0, 1, or None (no ordering available).
    """
    ecosystem = str(ecosystem).strip().lower()
    if ecosystem not in VALID_ECOSYSTEMS:
        return {"state": "unparseable", "result": None, "error": "unknown_ecosystem_qualifier"}

    if ecosystem in OPAQUE_ECOSYSTEMS:
        return {"state": "opaque", "result": 0 if version_a == version_b else None}

    try:
        result = _COMPARATORS[ecosystem](version_a, version_b)
    except ValueError:
        return {"state": "unparseable", "result": None}
    return {"state": "comparable", "result": result}


def version_state(ecosystem: str, version: str) -> str:
    """Classify a single raw version string: comparable, opaque, or unparseable."""
    result = compare_versions(ecosystem, version, version)
    if result["state"] == "unparseable" and result.get("error") != "unknown_ecosystem_qualifier":
        return "unparseable"
    if ecosystem in OPAQUE_ECOSYSTEMS:
        return "opaque"
    if result["state"] == "unparseable":
        return "unparseable"
    return "comparable"


# ---------------------------------------------------------------------------
# dpkg/APT: [epoch:]upstream[-debian.revision], dpkg --compare-versions order.
# ---------------------------------------------------------------------------

def _deb_split(version: str) -> tuple[int, str, str]:
    epoch = 0
    body = version
    if ":" in body:
        epoch_part, _, body = body.partition(":")
        if not epoch_part.isdigit():
            raise ValueError("invalid_deb_epoch")
        epoch = int(epoch_part)
    if body.count("-") > 1:
        raise ValueError("invalid_deb_revision")
    if "-" in body:
        upstream, _, revision = body.partition("-")
    else:
        upstream, revision = body, ""
    if not upstream:
        raise ValueError("invalid_deb_upstream")
    return epoch, upstream, revision


def _verrevcmp(a: str, b: str) -> int:
    """dpkg verrevcmp: digit runs compare numerically, other characters by the
    dpkg order where '~' sorts before everything and end-of-string first."""
    ia = ib = 0
    first_diff = 0
    while ia < len(a) or ib < len(b):
        while (ia < len(a) and not a[ia].isdigit()) or (ib < len(b) and not b[ib].isdigit()):
            ac = ord(a[ia]) if ia < len(a) else 0
            bc = ord(b[ib]) if ib < len(b) else 0
            if ac != bc:
                if ac == ord("~"):
                    return -1
                if bc == ord("~"):
                    return 1
                return -1 if ac < bc else 1
            ia += 1
            ib += 1
        while ia < len(a) and a[ia] == "0":
            ia += 1
        while ib < len(b) and b[ib] == "0":
            ib += 1
        while ia < len(a) and a[ia].isdigit() and ib < len(b) and b[ib].isdigit():
            if first_diff == 0:
                first_diff = ord(a[ia]) - ord(b[ib])
            ia += 1
            ib += 1
        if ia < len(a) and a[ia].isdigit():
            return 1
        if ib < len(b) and b[ib].isdigit():
            return -1
        if first_diff:
            return 1 if first_diff > 0 else -1
    return 0


def deb_compare(version_a: str, version_b: str) -> int:
    epoch_a, up_a, rev_a = _deb_split(version_a)
    epoch_b, up_b, rev_b = _deb_split(version_b)
    if epoch_a != epoch_b:
        return 1 if epoch_a > epoch_b else -1
    up_cmp = _verrevcmp(up_a, up_b)
    if up_cmp:
        return up_cmp
    return _verrevcmp(rev_a, rev_b)


# ---------------------------------------------------------------------------
# RPM/NEVRA: EVR ordering via rpmvercmp.
# ---------------------------------------------------------------------------

def rpmvercmp(version_a: str, version_b: str) -> int:
    a, b = version_a, version_b
    ia = ib = 0
    len_a, len_b = len(a), len(b)
    while True:
        while ia < len_a and not (a[ia].isalnum() or a[ia] in "~^"):
            ia += 1
        while ib < len_b and not (b[ib].isalnum() or b[ib] in "~^"):
            ib += 1
        char_a = a[ia] if ia < len_a else ""
        char_b = b[ib] if ib < len_b else ""
        if char_a == "~" or char_b == "~":
            if char_a != "~":
                return 1
            if char_b != "~":
                return -1
            ia += 1
            ib += 1
            continue
        if char_a == "^" or char_b == "^":
            # RPM: '^' marks a post-release snapshot, newer than the bare version.
            if char_a != "^":
                return -1
            if char_b != "^":
                return 1
            ia += 1
            ib += 1
            continue
        if ia >= len_a and ib >= len_b:
            return 0
        if ia >= len_a:
            return -1 if any(ch.isalnum() or ch in "~^" for ch in b[ib:]) else 0
        if ib >= len_b:
            return 1 if any(ch.isalnum() or ch in "~^" for ch in a[ia:]) else 0
        start_a, start_b = ia, ib
        if a[ia].isdigit():
            while ia < len_a and a[ia].isdigit():
                ia += 1
            while ib < len_b and b[ib].isdigit():
                ib += 1
            while start_a < ia - 1 and a[start_a] == "0":
                start_a += 1
            while start_b < ib - 1 and b[start_b] == "0":
                start_b += 1
            len_seg_a, len_seg_b = ia - start_a, ib - start_b
            if len_seg_a != len_seg_b:
                return 1 if len_seg_a > len_seg_b else -1
            if a[start_a:ia] != b[start_b:ib]:
                return 1 if a[start_a:ia] > b[start_b:ib] else -1
        else:
            while ia < len_a and a[ia].isalpha():
                ia += 1
            while ib < len_b and b[ib].isalpha():
                ib += 1
            seg_a, seg_b = a[start_a:ia], b[start_b:ib]
            if seg_a != seg_b:
                return 1 if seg_a > seg_b else -1


# ---------------------------------------------------------------------------
# Python PEP 440: epoch!release pre/post/dev +local.
# ---------------------------------------------------------------------------

PEP440_RE = re.compile(
    r"^(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:(?:\.)?(?P<pre_l>preview|alpha|beta|pre|rc|a|b|c)(?P<pre_n>\d+))?"
    r"(?:(?:\.)?(?P<post_l>post|rev|r)(?P<post_n>\d+))?"
    r"(?:(?:\.)?(?P<dev_l>dev)(?P<dev_n>\d+))?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[.\-_][a-z0-9]+)*))?$"
)

_PRE_RANK = {"a": 1, "alpha": 1, "b": 2, "beta": 2, "rc": 3, "c": 3, "pre": 3, "preview": 3}


def _pep440_parse(version: str) -> tuple[int, tuple[int, ...], tuple[int, int] | None, int | None, int | None, tuple[str, ...] | None]:
    match = PEP440_RE.fullmatch(version)
    if not match:
        raise ValueError("unparseable_pep440")
    epoch = int(match.group("epoch") or 0)
    release = tuple(int(part) for part in match.group("release").split("."))
    pre = None
    if match.group("pre_l"):
        rank = _PRE_RANK.get(match.group("pre_l"))
        if rank is None:
            raise ValueError("unparseable_pep440")
        pre = (rank, int(match.group("pre_n")))
    post = int(match.group("post_n")) if match.group("post_l") else None
    dev = int(match.group("dev_n")) if match.group("dev_l") else None
    local = None
    if match.group("local"):
        local = tuple(part.lower().replace("_", "-") for part in re.split(r"[.\-]", match.group("local")))
    return epoch, release, pre, post, dev, local


def _local_key(local: tuple[str, ...]) -> tuple[Any, ...]:
    key: list[Any] = []
    for part in local:
        if part.isdigit():
            key.append((1, int(part)))
        else:
            key.append((2, part))
    return tuple(key)


def pep440_compare(version_a: str, version_b: str) -> int:
    e_a, rel_a, pre_a, post_a, dev_a, loc_a = _pep440_parse(version_a)
    e_b, rel_b, pre_b, post_b, dev_b, loc_b = _pep440_parse(version_b)
    if e_a != e_b:
        return 1 if e_a > e_b else -1
    if rel_a != rel_b:
        return 1 if rel_a > rel_b else -1
    # dev < pre < release < post < local
    if dev_a is not None or dev_b is not None:
        if dev_a is None:
            return 1
        if dev_b is None:
            return -1
        if dev_a != dev_b:
            return 1 if dev_a > dev_b else -1
    if pre_a is not None or pre_b is not None:
        if pre_a is None:
            return 1
        if pre_b is None:
            return -1
        if pre_a != pre_b:
            return 1 if pre_a > pre_b else -1
    if post_a is not None or post_b is not None:
        if post_a is None:
            return -1
        if post_b is None:
            return 1
        if post_a != post_b:
            return 1 if post_a > post_b else -1
    if (loc_a is None) != (loc_b is None):
        return -1 if loc_a is None else 1
    if loc_a is not None and loc_b is not None:
        key_a, key_b = _local_key(loc_a), _local_key(loc_b)
        if key_a != key_b:
            return 1 if key_a > key_b else -1
    return 0


# ---------------------------------------------------------------------------
# npm SemVer 2.0.0: precedence incl. prerelease; build metadata ignored.
# ---------------------------------------------------------------------------

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


def _semver_parse(version: str) -> tuple[int, int, int, tuple[str, ...] | None]:
    match = SEMVER_RE.fullmatch(version)
    if not match:
        raise ValueError("unparseable_semver")
    major, minor, patch = (int(match.group(i)) for i in (1, 2, 3))
    prerelease = tuple(match.group(4).split(".")) if match.group(4) else None
    return major, minor, patch, prerelease


def _prerelease_key(identifiers: tuple[str, ...]) -> tuple[Any, ...]:
    key: list[Any] = []
    for ident in identifiers:
        if ident.isdigit():
            key.append((0, int(ident)))
        else:
            key.append((1, ident))
    return tuple(key)


def semver_compare(version_a: str, version_b: str) -> int:
    maj_a, min_a, pat_a, pre_a = _semver_parse(version_a)
    maj_b, min_b, pat_b, pre_b = _semver_parse(version_b)
    for left, right in ((maj_a, maj_b), (min_a, min_b), (pat_a, pat_b)):
        if left != right:
            return 1 if left > right else -1
    if pre_a is None and pre_b is None:
        return 0
    if pre_a is None:
        return 1
    if pre_b is None:
        return -1
    key_a, key_b = _prerelease_key(pre_a), _prerelease_key(pre_b)
    if key_a == key_b:
        return 0
    for left, right in zip(key_a, key_b):
        if left != right:
            return 1 if left > right else -1
    return 1 if len(key_a) > len(key_b) else -1


# ---------------------------------------------------------------------------
# WinGet / MSI ProductVersion: x.y.z with caps 255.255.65535.
# ---------------------------------------------------------------------------

MSI_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def _msi_parse(version: str) -> tuple[int, int, int]:
    match = MSI_RE.fullmatch(version)
    if not match:
        raise ValueError("unparseable_msi_product_version")
    parts = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if parts[0] > 255 or parts[1] > 255 or parts[2] > 65535:
        raise ValueError("msi_product_version_field_cap_exceeded")
    return parts


def msi_compare(version_a: str, version_b: str) -> int:
    a = _msi_parse(version_a)
    b = _msi_parse(version_b)
    if a == b:
        return 0
    return 1 if a > b else -1


_COMPARATORS = {
    "deb": deb_compare,
    "rpm": rpmvercmp,
    "pep440": pep440_compare,
    "semver": semver_compare,
    "msi": msi_compare,
}
