#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Release configuration that no build would catch:

- The release job that runs the Docker-based tests starts no Testcontainers reaper, the only container that
  would get the Docker socket next to the files that are about to be attested.
- Dependabot security updates for components shipped in the JAR use a commit type that makes release-please
  open a release; updates of test and CI dependencies use a hidden type that does not.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = {("maven", "/"), ("npm", "/widget")}


def release_problems(workflow: str) -> list:
    steps = [step for step in re.split(r"\n(?=\s+- [a-z-]+:)", workflow) if "verify -Dit" in step]
    disabled = re.compile(r'^\s+TESTCONTAINERS_RYUK_DISABLED: "true"$', re.MULTILINE)
    if not steps:
        return ["no release step runs ./mvnw verify -Dit"]
    return [] if all(disabled.search(step) for step in steps) else \
        ['the release step that runs verify -Dit must set TESTCONTAINERS_RYUK_DISABLED: "true"']


class Dependabot:
    """Reads the block layout of dependabot.yml line by line. A line it cannot place is a problem rather than a
    guess, because a prefix attached to the wrong entry would let a wrong configuration pass."""

    DIRECTORY = re.compile(r'"(/[^"]*)"')

    def __init__(self, text: str):
        self.entries, self.problems = [], []
        self.updates, self.item_indent, self.key_indent, self.entry, self.block = False, None, None, None, None
        for number, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                self.read(number, len(line) - len(line.lstrip(" ")), stripped)
        self.problems += [f"{entry['ecosystem']} entry has no directory"
                          for entry in self.entries if not entry["directories"]]

    def fail(self, number: int, reason: str) -> None:
        self.problems.append(f"dependabot.yml line {number}: {reason}")

    def read(self, number: int, indent: int, text: str) -> None:
        item = text.startswith("- ")
        if indent == 0 and not item:
            self.updates, self.item_indent, self.entry = text == "updates:", None, None
        elif self.updates and item and indent == (indent if self.item_indent is None else self.item_indent):
            self.start(number, indent, text)
        elif self.updates and self.entry is None and self.item_indent is None:
            self.fail(number, "updates must be a list of entries")
        elif self.updates and self.entry is not None:
            self.inside(number, indent, text, item)

    def start(self, number: int, indent: int, text: str) -> None:
        rest = text[1:].lstrip(" ")
        self.item_indent, self.key_indent, self.block = indent, indent + len(text) - len(rest), None
        key, _, value = rest.partition(":")
        if key != "package-ecosystem":
            self.entry = None
            self.fail(number, "an update entry must start with package-ecosystem")
            return
        self.entry = {"ecosystem": value.strip().strip('"'), "directories": []}
        self.entries.append(self.entry)

    def inside(self, number: int, indent: int, text: str, item: bool) -> None:
        if indent > self.key_indent or (item and indent == self.key_indent):
            self.nested(number, text, item)
        elif indent == self.key_indent:
            self.key(number, text)
        else:
            self.fail(number, "line is not part of an update entry")

    def key(self, number: int, text: str) -> None:
        self.block, _, value = text.partition(":")
        value = value.strip()
        if self.block == "directory":
            self.directory(number, value)
        elif self.block in ("directories", "commit-message") and value:
            self.fail(number, f"{self.block} must be a block, not an inline value")

    def nested(self, number: int, text: str, item: bool) -> None:
        if self.block == "directories":
            self.directory(number, text[1:].strip() if item else text)
        elif self.block == "commit-message":
            key, _, value = text.partition(":")
            if key in ("prefix", "prefix-development"):
                self.entry[key] = value.strip().strip('"')

    def directory(self, number: int, value: str) -> None:
        match = self.DIRECTORY.fullmatch(value)
        if match:
            self.entry["directories"].append(match.group(1))
        else:
            self.fail(number, "a directory must be a double-quoted absolute path")


def dependabot_problems(text: str, sections: list) -> list:
    hidden = {section["type"] for section in sections if section.get("hidden")}
    visible = {section["type"] for section in sections} - hidden
    reader = Dependabot(text)
    problems, seen = list(reader.problems), set()
    for entry in reader.entries:
        prefix = entry.get("prefix")
        for directory in entry["directories"]:
            target = (entry["ecosystem"], directory)
            seen.add(target)
            wanted = visible if target in SHIPPED else hidden
            if prefix not in wanted:
                problems.append(f"{target[0]} {directory}: prefix {prefix!r} must be one of {sorted(wanted)}")
            if entry.get("prefix-development", prefix) not in hidden:
                problems.append(f"{target[0]} {directory}: development updates must use one of {sorted(hidden)}")
    problems += [f"{ecosystem} {directory}: no Dependabot entry" for ecosystem, directory in sorted(SHIPPED - seen)]
    return problems


def main() -> int:
    sections = json.loads((ROOT / "release-please-config.json").read_text(encoding="utf-8"))["changelog-sections"]
    problems = release_problems((ROOT / ".github/workflows/release-please.yml").read_text(encoding="utf-8"))
    problems += dependabot_problems((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"), sections)
    for problem in problems:
        print(f"::error::{problem}")
    print(f"Release configuration check: {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
