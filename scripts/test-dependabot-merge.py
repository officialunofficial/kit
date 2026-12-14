#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise the merge policy without a token or a network connection."""

import json
import random
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("dependabot-merge.py")
policy = runpy.run_path(str(SCRIPT))
REPO = "owner/project"
BRANCH = "dependabot/cargo/update"
SHA = "a" * 40
BOT = "dependabot[bot]"
ENTRY = """- dependency-name: example
  dependency-version: 1.1.0
  dependency-type: direct:production
  update-type: version-update:semver-minor
  dependency-group: cargo-minor
"""
MESSAGE = (
    "Update dependencies\n\n---\nupdated-dependencies:\n"
    + ENTRY
    + ENTRY.replace("semver-minor", "semver-patch")
    + "...\n\nSigned-off-by: dependabot[bot] <support@github.com>"
)


class Workflow(unittest.TestCase):
    def test_only_run_the_default_branch_script(self):
        workflows = SCRIPT.parents[1] / ".github/workflows"
        text = (workflows / "dependabot-auto-merge.yml").read_text()
        self.assertNotIn("pull_request_target", text)
        self.assertIn("workflow_run:", text)
        self.assertIn(
            "github.event.workflow_run.head_repository.id == github.event.repository.id",
            text,
        )
        self.assertIn("ref: ${{ github.sha }}", text)
        self.assertIn("persist-credentials: false", text)
        self.assertNotIn("pull-requests: write", text)
        for path in ("rust.yml", "gates.yml"):
            name = (workflows / path).read_text().splitlines()[0].removeprefix("name: ")
            self.assertIn(name, text)


class Policy(unittest.TestCase):
    def setUp(self):
        self.pr = dict(
            number=1,
            user=dict(login=BOT),
            draft=False,
            base=dict(ref="main"),
            head=dict(repo=dict(full_name=REPO), ref=BRANCH, sha=SHA),
        )
        self.commit = dict(
            sha=SHA,
            author=dict(login=BOT),
            committer=dict(login="web-flow"),
            commit=dict(verification=dict(verified=True), message=MESSAGE),
        )
        self.gates = [
            dict(
                name=name,
                app=dict(id=15368),
                head_sha=SHA,
                status="completed",
                conclusion="success",
            )
            for name in ("Rust CI gate", "Gates CI gate")
        ]

    def decision(self, count=1):
        responses = [
            [self.pr],
            [self.commit] * count,
            dict(total_count=len(self.gates), check_runs=self.gates),
            dict(merged=True),
        ]
        with (
            patch.dict("os.environ", GITHUB_REPOSITORY=REPO),
            patch(
                "subprocess.check_output", side_effect=list(map(json.dumps, responses))
            ) as gh,
        ):
            policy["merge"](BRANCH, SHA)
        return [c.args[0] for c in gh.call_args_list if "PUT" in c.args[0]]

    def test_only_merge_the_checked_head(self):
        self.assertEqual(
            self.decision(),
            [
                [
                    "gh",
                    "api",
                    f"repos/{REPO}/pulls/1/merge",
                    "-X",
                    "PUT",
                    "-f",
                    f"sha={SHA}",
                    "-f",
                    "merge_method=squash",
                ]
            ],
        )

    def test_require_one_verified_bot_commit_from_this_repository(self):
        self.assertFalse(self.decision(count=2))
        for field, replacement in [
            (self.pr, dict(draft=True)),
            (self.pr["user"], dict(login="other")),
            (self.pr["head"]["repo"], dict(full_name="fork/project")),
            (self.pr["head"], dict(sha="new")),
            (self.pr["base"], dict(ref="other")),
            (self.commit, dict(sha="new")),
            (self.commit["author"], dict(login="other")),
            (self.commit["committer"], dict(login="other")),
            (self.commit["commit"]["verification"], dict(verified=False)),
            (self.commit["commit"], dict(message=MESSAGE.replace("patch", "major"))),
        ]:
            with self.subTest(change=replacement), patch.dict(field, replacement):
                self.assertFalse(self.decision())

    def test_both_gates_must_pass_for_this_commit(self):
        for gate in self.gates:
            for change in [
                dict(name="other"),
                dict(app=dict(id=1)),
                dict(head_sha="old"),
                dict(status="in_progress"),
                dict(conclusion="skipped"),
                dict(conclusion="failure"),
            ]:
                with (
                    self.subTest(gate=gate["name"], change=change),
                    patch.dict(gate, change),
                ):
                    self.assertFalse(self.decision())
        self.gates.append(self.gates[0])
        self.assertFalse(self.decision())

    def test_fuzz_update_types(self):
        rng = random.Random(0)
        for _ in range(1024):
            value = rng.randbytes(rng.randrange(64)).decode("latin1")
            candidate = MESSAGE.replace("semver-patch", "semver-" + value)
            self.assertEqual(policy["eligible"](candidate), value in ("minor", "patch"))

    def test_signed_metadata(self):
        eligible = policy["eligible"]
        self.assertTrue(
            eligible(
                MESSAGE.replace(ENTRY, "").replace(
                    "  dependency-group: cargo-minor\n", ""
                )
            )
        )
        for invalid in [
            MESSAGE + MESSAGE,
            MESSAGE + "extra",
            MESSAGE.replace("patch", "unknown"),
            MESSAGE.replace("  update-type: version-update:semver-minor\n", ""),
            MESSAGE.replace("minor\n  dependency-group", "major\n  dependency-group"),
        ]:
            self.assertFalse(eligible(invalid))


if __name__ == "__main__":
    unittest.main()
