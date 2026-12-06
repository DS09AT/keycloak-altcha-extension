# SPDX-License-Identifier: Apache-2.0
"""Shared helpers for the commit checks: the commits of a pull request and their metadata."""
import subprocess


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def commits(base: str, head: str, *options: str) -> list[str]:
    return git("rev-list", *options, f"{base}..{head}").split()


def field(commit: str, placeholder: str) -> str:
    return git("log", "-1", f"--format={placeholder}", commit).strip()
