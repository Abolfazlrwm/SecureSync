#!/usr/bin/env python3
"""Extract one version's section from CHANGELOG.md as release notes.

Used by the Release workflow so a GitHub release carries the same
curated notes the changelog has, instead of the auto-generated commit
list. Exits non-zero when the version has no section — the workflow
treats that as "fall back to --generate-notes" rather than failing the
release.

Usage:
    python scripts/extract_release_notes.py 1.8.0 [path/to/CHANGELOG.md]
"""

from __future__ import annotations

import re
import sys
from pathlib import Path


def extract(changelog: str, version: str) -> str | None:
    """Return the body of ``## [version]``'s section, or ``None`` if absent."""
    # Matches "## [1.8.0]" and "## [1.8.0] - 2026-12-01" alike.
    heading = re.compile(rf"^## \[{re.escape(version)}\](?:\s*-.*)?$", re.MULTILINE)
    match = heading.search(changelog)
    if match is None:
        return None
    start = match.end()
    next_heading = re.search(r"^## ", changelog[start:], re.MULTILINE)
    body = changelog[start : start + next_heading.start()] if next_heading else changelog[start:]
    return body.strip()


def main(argv: list[str]) -> int:
    if len(argv) < 2 or len(argv) > 3:
        print("usage: extract_release_notes.py VERSION [CHANGELOG_PATH]", file=sys.stderr)
        return 2
    version = argv[1].lstrip("v")
    changelog_path = Path(argv[2]) if len(argv) == 3 else Path("CHANGELOG.md")
    body = extract(changelog_path.read_text(encoding="utf-8"), version)
    if body is None:
        print(f"no '## [{version}]' section in {changelog_path}", file=sys.stderr)
        return 1
    if not body:
        print(f"'## [{version}]' section is empty in {changelog_path}", file=sys.stderr)
        return 1
    print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
