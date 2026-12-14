#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Pin the invariants of the GitHub workflows of kit.

The checks read text only, so they need no YAML library. They cover:
  - one toolchain version: rust/rust-toolchain.toml is the source, and the
    places that cannot read it (clippy.toml, Cargo.toml) match it;
  - the gates.yml jobs: a time limit, actions pinned by commit SHA, exact tool
    versions, a read-only token, and a gate job that needs every job;
  - the slow jobs of gates.yml run only on main, by hand or with the label;
  - the audit ignore lists agree with rust/deny.toml;
  - every workflow is explained in docs/CI.md;
  - the publish check never publishes.

Run from any directory:  python3 -I -B scripts/test-ci-gates.py
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
GATES = WORKFLOWS / "gates.yml"
SLOW = {"fuzz-smoke", "ignored-lane", "release-artifact", "publish-dry-run"}


def strip_comments(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def gate_jobs():
    text = strip_comments(GATES.read_text())
    chunks = re.split(r"(?m)^  ([a-z-]+):\n", text.split("\njobs:\n")[1])
    return dict(zip(chunks[1::2], chunks[2::2]))


class Gates(unittest.TestCase):
    def test_mutation_shards_cover_the_full_range(self):
        text = strip_comments((WORKFLOWS / "mutants.yml").read_text())
        plan, jobs = text.split("  mutants-diff:", 1)
        choices = re.findall(r"shards=\[([0-9,]+)\]", plan)
        self.assertEqual(len(choices), 2)
        for choice in choices:
            indexes = [int(n) for n in choice.split(",")]
            self.assertEqual(indexes, list(range(len(indexes))))
        self.assertIn("shard: ${{ fromJSON(needs.plan.outputs.shards) }}", jobs)
        self.assertIn('--shard "${{ matrix.shard }}/${{ strategy.job-total }}"', jobs)
        self.assertIn("fail-fast: false", jobs)
        self.assertIn("name: mutants-diff-report-${{ matrix.shard }}", jobs)

    def test_gc_mutants_require_an_actual_counterexample(self):
        script = ROOT / "formal/quint/gc/check.sh"
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "quint"
            stub.write_text("""#!/bin/sh
case "$*" in
  *--main=relyOnRetired*|*--main=skipFlush*|*--main=graceByCover*)
    echo "$VERDICT"
    exit 1 ;;
esac
""")
            stub.chmod(0o755)
            for verdict, expected in [("parse error", 1), ("[violation] Found an issue", 0)]:
                env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"], VERDICT=verdict)
                result = subprocess.run(["bash", str(script)], env=env, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_fuzz_targets_match_the_manifest_and_guide(self):
        root = ROOT / "rust/fuzz"
        names = sorted(path.stem for path in (root / "fuzz_targets").glob("*.rs"))
        self.assertTrue(names)
        manifest = (root / "Cargo.toml").read_text()
        guide = (ROOT / "docs/FUZZ.md").read_text()
        self.assertEqual(names, sorted(re.findall(r'^path = "fuzz_targets/(\w+)\.rs"$', manifest, re.M)))
        self.assertEqual(names, sorted(re.findall(r"^\| `fuzz_targets/(\w+)\.rs`", guide, re.M)))

    def test_fuzz_smoke_reports_failure_and_runs_the_remaining_targets(self):
        script = ROOT / "scripts/run-fuzz-smoke.sh"
        for workflow in ("gates.yml", "fuzz.yml"):
            self.assertIn(script.name, (WORKFLOWS / workflow).read_text())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fuzz_targets").mkdir()
            for name in ("first", "last"):
                (root / "fuzz_targets" / (name + ".rs")).touch()
                binary = root / name
                binary.write_text('#!/bin/sh\necho "$@" >> calls\nexit ' + ("1" if name == "first" else "0") + "\n")
                binary.chmod(0o700)
            result = subprocess.run(["bash", script, root, "5"], cwd=root, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual((root / "calls").read_text().splitlines(), [
                f"-artifact_prefix=artifacts/{name}/ -runs=100 -max_total_time=5 corpus/{name}"
                for name in ("first", "last")
            ])
            (root / "fuzz_targets/first.rs").unlink()
            subprocess.run(["bash", script, root, "60"], cwd=root, capture_output=True, check=True)

    def test_toolchain_version_is_one_value(self):
        channel = re.search(r'channel = "([^"]+)"', (ROOT / "rust/rust-toolchain.toml").read_text()).group(1)
        self.assertIn(f'msrv = "{channel}"', (ROOT / "clippy.toml").read_text())
        self.assertRegex((ROOT / "rust/Cargo.toml").read_text(), rf'(?m)^rust-version = "{re.escape(channel)}"$')
        readers = [ROOT / ".github/actions/setup-rust/action.yml"] + sorted(WORKFLOWS.glob("*.yml"))
        for path in readers:
            with self.subTest(reader=path.name):
                self.assertNotIn(channel, strip_comments(path.read_text()))
        result = subprocess.run(["bash", str(ROOT / "scripts/toolchain-version.sh")], text=True, capture_output=True)
        self.assertEqual((result.returncode, result.stdout), (0, channel + "\n"))

    def test_nightly_date_is_one_value(self):
        fuzz = gate_jobs()["fuzz-smoke"]
        install = re.search(r"toolchain install (nightly-\d{4}-\d{2}-\d{2})", fuzz).group(1)
        self.assertIn(f"cargo +{install} fuzz build", fuzz)

    def test_wasm_bindgen_matches_the_lock_file(self):
        lock = (ROOT / "rust/Cargo.lock").read_text()
        locked = re.search(r'name = "wasm-bindgen"\nversion = "([^"]+)"', lock).group(1)
        self.assertIn(f"wasm-bindgen-cli@{locked}\n", gate_jobs()["wasm"])
        self.assertIn("bash scripts/wasm-smoke.sh", gate_jobs()["wasm"])

    def test_docs_explain_every_workflow(self):
        text = (ROOT / "docs/CI.md").read_text()
        for path in sorted(WORKFLOWS.glob("*.yml")):
            self.assertIn(f"- `{path.name}` ", text)

    def test_audit_ignores_match_deny_toml(self):
        deny = re.findall(r'\{ id = "(RUSTSEC-[\d-]+)"', (ROOT / "rust/deny.toml").read_text())
        audit = re.findall(r"--ignore (RUSTSEC-[\d-]+)", gate_jobs()["supply"])
        self.assertTrue(deny)
        self.assertEqual(sorted(deny), sorted(audit))
        sweep = strip_comments((WORKFLOWS / "rust-security.yml").read_text())
        self.assertEqual(sorted(deny), sorted(re.findall(r"--ignore (RUSTSEC-[\d-]+)", sweep)))
        recipes = strip_comments((ROOT / "justfile").read_text())
        self.assertEqual(sorted(deny), sorted(re.findall(r"--ignore (RUSTSEC-[\d-]+)", recipes)))


    def test_gates_workflow_follows_the_practice(self):
        jobs = gate_jobs()
        self.assertIn("ci-gate", jobs)
        needs = re.search(r"(?m)^    needs: \[(.*)\]$", jobs["ci-gate"]).group(1).split(", ")
        self.assertEqual(sorted(needs), sorted(j for j in jobs if j != "ci-gate"))
        self.assertTrue(SLOW <= set(jobs))
        slow_env = re.search(r"SLOW: (.*)", jobs["ci-gate"]).group(1).split()
        self.assertEqual(sorted(slow_env), sorted(SLOW))
        for name, body in jobs.items():
            with self.subTest(job=name):
                self.assertRegex(body, r"(?m)^    timeout-minutes: \d+$")
                for use in re.findall(r"uses: (\S+)", body):
                    self.assertTrue(use.startswith("./") or re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", use), use)
                if name in SLOW:
                    self.assertIn("full-ci", body)
                    self.assertIn("github.event_name == 'workflow_dispatch'", body)
                elif name != "ci-gate":
                    self.assertNotIn("full-ci", body)
        text = strip_comments(GATES.read_text())
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read$")
        self.assertNotIn("secrets.", text)
        for tool in re.findall(r"tool: (\S+)", text):
            for item in tool.split(","):
                self.assertRegex(item, r"^[\w-]+@\d+\.\d+\.\d+$", f"{item} has no exact version")

    def test_public_workflows_have_the_gate_job_and_no_secret(self):
        text = strip_comments((WORKFLOWS / "rust.yml").read_text())
        jobs = re.findall(r"(?m)^  ([a-z-]+):$", text.split("\njobs:\n")[1])
        self.assertIn("ci-gate", jobs)
        needs = re.search(r"(?m)^    needs: \[(.*)\]$", text).group(1).split(", ")
        self.assertEqual(sorted(needs), sorted(j for j in jobs if j != "ci-gate"))
        for name in ("rust.yml", "rust-security.yml", "connect-latest.yml"):
            body = strip_comments((WORKFLOWS / name).read_text())
            with self.subTest(workflow=name):
                self.assertNotIn("secrets.", body)
                self.assertRegex(body, r"(?m)^permissions:\n  contents: read$")

    def test_connect_probe_runs_weekly_and_on_manifest_changes(self):
        body = strip_comments((WORKFLOWS / "connect-latest.yml").read_text())
        self.assertIn("cron:", body)
        self.assertIn("'**/Cargo.lock'", body)
        self.assertIn("bash scripts/check-connect-latest.sh", body)

    def test_publish_check_never_publishes(self):
        script = ROOT / "scripts/check-publish.sh"
        text = strip_comments(script.read_text())
        for line in re.findall(r"(?m)^\s*(?:publish=\()?cargo publish\b.*$", text):
            self.assertIn("--dry-run", line)
        self.assertEqual(len(re.findall(r"cargo publish", text)), 1)
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "calls"
            fake = Path(tmp) / "bin"
            fake.mkdir()
            cargo = fake / "cargo"
            cargo.write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> "{log}"\n'
                'if [ "$1" = metadata ]; then\n'
                f'  echo \'{{"target_directory":"{tmp}/target","packages":[{{"name":"a","publish":null}},{{"name":"b","publish":[]}}]}}\'\n'
                "fi\n"
                'if [ "$1" = package ]; then\n'
                f'  mkdir -p "{tmp}/target/package"; echo x > "{tmp}/target/package/a-0.1.0.crate"\n'
                "fi\n"
            )
            cargo.chmod(0o755)
            env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}", "CARGO_REGISTRY_TOKEN": "t"}
            result = subprocess.run(["bash", str(script)], text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = log.read_text().splitlines()
            publish = [c for c in calls if c.startswith("publish")]
            self.assertEqual(publish, ["publish --workspace --dry-run --locked"])
            package = [c for c in calls if c.startswith("package")]
            self.assertEqual(package, ["package -p a --locked --no-verify"])
            for arg in (["--no-dry-run"], ["--allow-dirty", "x"], ["publish"]):
                with self.subTest(arg=arg):
                    before = log.read_text()
                    result = subprocess.run(["bash", str(script), *arg], text=True, capture_output=True, env=env)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(log.read_text(), before)


if __name__ == "__main__":
    sys.exit(not unittest.main(exit=False).result.wasSuccessful())
