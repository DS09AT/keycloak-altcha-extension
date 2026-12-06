#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every source file of this project carries an SPDX license identifier in its first lines."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAG = "SPDX-License-Identifier: Apache-2.0"
SUFFIXES = {".java", ".js", ".mjs", ".ftl", ".py", ".css"}


def sources() -> list[Path]:
    found = [path for folder in ("src", "tools") for path in (ROOT / folder).rglob("*")
             if path.is_file() and path.suffix in SUFFIXES and "node_modules" not in path.parts]
    return sorted(found)


def main() -> int:
    files = sources()
    missing = [path for path in files if TAG not in "\n".join(path.read_text(encoding="utf-8").splitlines()[:3])]
    for path in missing:
        print(f"::error file={path.relative_to(ROOT)}::missing {TAG}")
    print(f"SPDX check: {len(files)} files")
    return 1 if missing or not files else 0


if __name__ == "__main__":
    sys.exit(main())
