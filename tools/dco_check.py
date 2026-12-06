#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Developer Certificate of Origin: every commit in BASE..HEAD needs a Signed-off-by trailer that
names its author exactly. No commit is exempt, bots and merge commits included."""
import sys

from git_range import commits, field


def main(base: str, head: str) -> int:
    failed = 0
    checked = commits(base, head)
    for commit in checked:
        author = field(commit, "%an <%ae>")
        trailers = field(commit, "%(trailers:key=Signed-off-by,valueonly,unfold)").splitlines()
        if author not in (line.strip() for line in trailers):
            print(f"::error::Commit {commit} lacks 'Signed-off-by: {author}'. "
                  "Add it with git commit --amend -s or git rebase --signoff.")
            failed += 1
    print(f"DCO check: {len(checked)} commits")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: dco_check.py BASE HEAD")
    sys.exit(main(sys.argv[1], sys.argv[2]))
