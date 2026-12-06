#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Aggregate CI result behind the required check "checks passed".

Pull requests need every job. A manual run may skip the pull-request-only jobs (DCO, Conventional
Commits, dependency review) only on release-please's branch with release-please's own release commit
at its head, because pull requests opened with GITHUB_TOKEN start no workflow."""
import os
import re
import sys

from git_range import field

# release-please names its branch after the target branch and the package.
RELEASE_BRANCH = "release-please--branches--main--components--keycloak-altcha-extension"
RELEASE_AUTHOR = "github-actions[bot]"
RELEASE_SUBJECT = re.compile(r"^chore\(main\): release \d+\.\d+\.\d+$")
ALWAYS = ("build", "integration")
PULL_REQUEST_ONLY = ("dependency-review", "dco", "commits")


def release_head() -> bool:
    return (os.environ.get("GITHUB_REF_NAME") == RELEASE_BRANCH
            and field("HEAD", "%an") == RELEASE_AUTHOR
            and bool(RELEASE_SUBJECT.match(field("HEAD", "%s"))))


def expected_for_pull_request_only(event: str) -> str | None:
    if event == "pull_request":
        return "success"
    if event == "push" or (event == "workflow_dispatch" and release_head()):
        return "skipped"
    return None


def main() -> int:
    event = os.environ["GITHUB_EVENT_NAME"]
    expected_skip = expected_for_pull_request_only(event)
    if expected_skip is None:
        print(f"::error::A {event} run counts only on {RELEASE_BRANCH} with release-please's release commit at its head.")
        return 1
    expected = {job: "success" for job in ALWAYS} | {job: expected_skip for job in PULL_REQUEST_ONLY}
    failed = [job for job, result in expected.items() if os.environ.get(f"RESULT_{job.upper().replace('-', '_')}") != result]
    for job in failed:
        print(f"::error::{job} ended with '{os.environ.get('RESULT_' + job.upper().replace('-', '_'))}', expected '{expected[job]}'")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
