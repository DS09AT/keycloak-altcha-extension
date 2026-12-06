#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Conventional Commits: release-please derives versions and the changelog from the subject of every
commit in BASE..HEAD. Merge commits are skipped; their content is checked through their parents."""
import json
import re
import sys
from pathlib import Path

from git_range import commits, field

CONFIG = Path(__file__).resolve().parent.parent / "release-please-config.json"


def pattern() -> re.Pattern[str]:
    types = [section["type"] for section in json.loads(CONFIG.read_text())["changelog-sections"]]
    return re.compile(rf"^({'|'.join(types)})(\([a-z0-9][a-z0-9._/-]*\))?!?: \S.{{0,99}}$")


def main(base: str, head: str) -> int:
    expected = pattern()
    failed = 0
    checked = commits(base, head, "--no-merges")
    for commit in checked:
        subject = field(commit, "%s")
        if not expected.match(subject):
            print(f"::error::Commit {commit}: '{subject}' is not a Conventional Commit "
                  "(type(scope)!: subject, with a type from release-please-config.json).")
            failed += 1
    print(f"Conventional Commits check: {len(checked)} commits")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: commit_check.py BASE HEAD")
    sys.exit(main(sys.argv[1], sys.argv[2]))
