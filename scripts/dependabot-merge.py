#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Squash a single signed Dependabot update after both required checks pass."""

import json
import os
import re
import subprocess

BOT = "dependabot[bot]"
GATES = ("Rust CI gate", "Gates CI gate")


def eligible(message):
    # Accept only the signed metadata block at the end of the commit.
    # Each dependency needs its own update type. Unknown formats need review.
    marker = "\n---\nupdated-dependencies:\n"
    if message.count(marker) != 1:
        return False
    block = message.split(marker)[1]
    return (
        re.fullmatch(
            r"(?:- dependency-name: [^\n]+\n"
            r"(?:  dependency-version: [^\n]+\n)?"
            r"  dependency-type: [^\n]+\n"
            r"  update-type: version-update:semver-(?:patch|minor)\n"
            r"(?:  dependency-group: [^\n]+\n)?)+"
            r"\.\.\.\n\nSigned-off-by: dependabot\[bot\] <support@github\.com>\n?",
            block,
        )
        is not None
    )


def api(path, *args):
    return json.loads(
        subprocess.check_output(
            ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}", *args]
        )
    )


def merge(branch, sha):
    repo = os.environ["GITHUB_REPOSITORY"]
    # The run can outlive its pull request or a rebase. Resolve the live head.
    pulls = api(
        "pulls",
        "-X",
        "GET",
        "-f",
        "base=main",
        "-f",
        "state=open",
        "-f",
        f"head={repo.split('/')[0]}:{branch}",
    )
    if len(pulls) != 1:
        return
    pr = pulls[0]
    head = pr["head"]
    if (
        pr["user"]["login"] != BOT
        or pr["draft"]
        or pr["base"]["ref"] != "main"
        or head["repo"]["full_name"] != repo
        or head["ref"] != branch
        or head["sha"] != sha
    ):
        return

    path = f"pulls/{pr['number']}"
    commits = api(f"{path}/commits?per_page=2")
    if len(commits) != 1:
        return
    commit = commits[0]
    if (
        commit["sha"] != sha
        or (commit["author"] or {}).get("login") != BOT
        or (commit["committer"] or {}).get("login") != "web-flow"
        or commit["commit"]["verification"]["verified"] is not True
        or not eligible(commit["commit"]["message"])
    ):
        return

    checks = api(f"commits/{sha}/check-runs?filter=latest&per_page=100")
    if checks["total_count"] != len(checks["check_runs"]):
        return
    for name in GATES:
        matches = [c for c in checks["check_runs"] if c["name"] == name]
        if len(matches) != 1:
            return
        gate = matches[0]
        if (
            gate["app"]["id"] != 15368
            or gate["head_sha"] != sha
            or gate["status"] != "completed"
            or gate["conclusion"] != "success"
        ):
            return
    result = api(
        f"{path}/merge", "-X", "PUT", "-f", f"sha={sha}", "-f", "merge_method=squash"
    )
    if not result["merged"]:
        raise SystemExit("GitHub declined the merge.")


if __name__ == "__main__":
    merge(os.environ["HEAD_BRANCH"], os.environ["HEAD_SHA"])
