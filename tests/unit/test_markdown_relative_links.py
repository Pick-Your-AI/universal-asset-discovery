"""Every relative link in a tracked Markdown file points at a path that exists.

Links that start with a scheme (https:, mailto:) or with ``#`` are not checked. Fenced code
blocks are skipped. Anchors after ``#`` are not checked, only the file or folder part.
"""

from __future__ import annotations

import re
import subprocess
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LINK = re.compile(r"\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FENCE = re.compile(r"```.*?```", re.S)
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _markdown_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.md"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    ).stdout.decode()
    return [ROOT / name for name in out.split("\0") if name]


def _broken_links(path: Path) -> list[str]:
    text = FENCE.sub("", path.read_text(encoding="utf-8", errors="replace"))
    broken = []
    for match in LINK.finditer(text):
        target = match.group(1).strip("<>")
        if SCHEME.match(target) or target.startswith("#"):
            continue
        rel = urllib.parse.unquote(target.split("#", 1)[0])
        if not rel:
            continue
        resolved = ROOT / rel.lstrip("/") if rel.startswith("/") else path.parent / rel
        if not resolved.exists():
            broken.append(target)
    return broken


def test_relative_markdown_links_resolve() -> None:
    failures = []
    for path in _markdown_files():
        for target in _broken_links(path):
            failures.append(f"{path.relative_to(ROOT)}: {target}")
    assert not failures, "Broken relative links:\n" + "\n".join(failures)
