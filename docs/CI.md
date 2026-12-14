# CI

All gates of kit run on GitHub Actions. Kit is a public repository, so the
runners cost nothing, and contributors read every result on GitHub. No Cloud
Build trigger or image remains.

## The two checks to require

- `Rust CI gate` of `rust.yml`.
- `Gates CI gate` of `gates.yml`.

## Fast and slow jobs

A pull request runs the fast jobs. The slow jobs run by hand before a release,
and on a pull request with the label `full-ci`. They never run on a push. A slow job that does
not run counts as passed in `Gates CI gate`.

| Kind | Jobs | When |
|---|---|---|
| Fast | `fmt`, `clippy`, `msrv`, `build and test`, `nextest` (`rust.yml`); `docs`, `cli-baseline`, `wasm`, `golden`, `unsafe`, `writing`, `supply` (`gates.yml`) | Every pull request and every push to `main`. |
| Slow | `fuzz-smoke`, `ignored-lane`, `release-artifact`, `publish-dry-run` (`gates.yml`) | By hand (`gh workflow run gates.yml --ref main`) and a pull request with `full-ci`. |

Put the label `full-ci` on a pull request that changes tests that need real
timers or `ssh`, the fuzz targets, a manifest or the release scripts. Put it
on the release pull request too.

Before a release, start the slow jobs and the macOS leg by hand on the release
commit. A red slow job blocks the release.

## S3 streaming checks

The serial checks run SSH locally. They exclude the S3 cases because the
runner has no bucket. Run those cases separately from `rust/` against a
disposable S3-compatible bucket. Each case writes under a unique prefix.
Allow space for a 1 GiB transfer and discard the bucket afterward.

Set `KIT_TEST_S3_ENDPOINT`, `KIT_TEST_S3_BUCKET`, `KIT_TEST_S3_ACCESS_KEY`
and `KIT_TEST_S3_SECRET_KEY` in the test environment. Use credentials scoped
to that bucket. `KIT_TEST_S3_REGION` defaults to `us-east-1`. A missing
required setting fails the run.

```sh
cargo test --locked -p kit-bin --features s3 --test ssh_s3_streaming -- --ignored --test-threads=1 s3::
```

The cases check that an upload matches its signed bytes, short or changed
bodies fail, error responses stay out of the download sink, attestations
stay separate from objects and heap use stays bounded during transfer.

## Why this split

The split follows guidance from Google and its partners:

- DORA asks for tests that give feedback "in a few minutes", with about 10
  minutes as the upper limit, and for a fix or a revert of a broken build at
  once ([Continuous integration](https://dora.dev/devops-capabilities/technical/continuous-integration)).
- Software Engineering at Google asks that presubmit run "only fast, reliable"
  tests. It allows longer times and some instability after the merge, with
  "proper mechanisms to deal with it" ([Continuous Integration](https://abseil.io/resources/swe-book/html/ch23.html)).
  The same chapter treats a rollback as the preferred fix for a broken build.
- The OpenSSF Scorecard, which Google co-created, checks that a workflow pins
  its dependencies by hash (`Pinned-Dependencies`) and that its token has the
  least privilege (`Token-Permissions`)
  ([checks](https://github.com/ossf/scorecard/blob/main/docs/checks.md)).

## Practice in the workflows

- The token reads the repository and nothing else. A job that needs more asks for it.
- A newer push to a pull request cancels the older run.
- Every action has a full commit SHA. Every tool has one exact version.
- Every job has a time limit.
- The Rust jobs use the lockfile cache of `rust-cache`. A test of [kache](https://github.com/kunobi-ninja/kache) with the GitHub cache backend ran the nextest jobs in 7.0 to 9.0 minutes on a fresh pull request, the same as `rust-cache` (7.4 to 8.7). A rerun on the branch that saved the cache took about 3 minutes, but a normal pull request does not get that. Try an S3 or R2 backend before you try kache again.
- A job that runs several gates runs all of them and fails at the end, so one run shows every failure.
- `scripts/test-ci-gates.py` pins these rules.

## Why each workflow exists

- `rust.yml` runs format, clippy, the minimum Rust version, doctests, the version contract and nextest. Its `Rust CI gate` job is the first check to require.
- `gates.yml` runs every other Linux gate. Its `Gates CI gate` job is the second check to require.
- `connect-latest.yml` probes the latest compatible patches of the Connect stack. It runs when a manifest changes and every Monday.
- `rust-security.yml` runs the advisory sweep every Monday. It runs the commands of the `supply` job of `gates.yml`.
- `docs-lint.yml` runs the spec and path checks when a document changes. It
  also checks that the docs name the current release by version and name no
  commit of this repository by hash.
- `actionlint.yml` lints the workflow files.
- `third-party-notices.yml` runs the license check when a dependency changes.
- `proto.yml` runs the `buf` breaking check against the base branch and the generated-code check.
- `semver.yml` needs the release tags in the git history. It runs `scripts/check-semver.sh`.
- `mutants.yml` runs for hours. A pull request mutates only the changed lines. At 100 added lines in the security crates, six jobs divide the same mutations round-robin. A weekly run sweeps the security crates.
- `fuzz.yml` builds all fuzz targets once each night with a floating nightly toolchain. Each target runs for up to 100 inputs or 60 seconds. A failed target does not skip the rest. It keeps crash artifacts on GitHub. The `fuzz-smoke` job of `gates.yml` covers the pinned nightly.
- `formal.yml` needs Java, Node and Apalache, and its jobs run for hours.
- `macos.yml` runs the macOS test leg by hand only. A maintainer starts it before a release. It never runs on a push or a pull request.
- `dependabot-auto-merge.yml` runs when either required workflow finishes.
  It reads only the merge script from the default branch. It checks the open
  pull request and its single verified Dependabot commit against the run's
  head commit. Every dependency must declare a patch or minor update in the
  signed message. Both required checks must pass on that same commit.
  GitHub rejects the merge if the head changes. Other updates need review.
- `release-plz.yml` opens the release pull request. It does nothing until a maintainer enables it with a repository variable.
- `release.yml` signs and publishes a release. The signing identity is the workflow itself.
- `release-verify.yml` runs by hand after a release. Its Homebrew check needs a macOS runner.
- `reproducible-build.yml` builds the release binary twice in two directories and compares the hashes.

## Changing the toolchain version

`rust/rust-toolchain.toml` is the one source of the Rust version.
`scripts/toolchain-version.sh` prints it, and the setup action calls that
script. Two places cannot read the file: `msrv` in `clippy.toml` and
`rust-version` in `rust/Cargo.toml`. Change the toolchain file and those two
places in one commit. The date of the nightly toolchain appears only in the
`fuzz-smoke` job of `gates.yml`.
