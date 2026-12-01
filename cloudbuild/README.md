# Cloud Build CI for kit

Most Linux gates of kit run on GitHub Actions. Cloud Build keeps only the work
that needs the toolchain image, a larger machine or a durable cache for a
rare, path-filtered check. This directory holds those build configurations.
`scripts/setup-cloud-build.sh` sets up the Google Cloud side and creates the
triggers. A maintainer runs that script once. No build runs it.

## Why most gates run on GitHub Actions

Kit is a public repository, so GitHub runners cost nothing. Contributors read
the result on GitHub. The gates run in parallel jobs. A job that fails does not
hide the other jobs. This follows the guidance on fast and actionable feedback
in [Continuous Integration](https://abseil.io/resources/swe-book/html/ch23.html)
of Software Engineering at Google.

The gates that a pull request must pass are two GitHub jobs:

- `Rust CI gate` of `rust.yml`.
- `Gates CI gate` of `gates.yml`.

## Scope

| Work | Where | Why |
|---|---|---|
| Format, lint, minimum Rust version, doctests, tests, version contract | GitHub Actions (`rust.yml`) | Contributors read the result on GitHub. |
| Docs, default build, wasm, fuzz smoke, golden vectors, unsafe policy, writing rules, supply checks and the ignored-test lane | GitHub Actions (`gates.yml`) | Public runners cost nothing. |
| Generated protocol code | GitHub Actions (`proto.yml`) | The `buf` check compares a pull request with its base. |
| Third-party notices, release artifact check, publish dry run | Cloud Build (`supply.yaml`) | They need the toolchain image, and they run only when a manifest or release input changes. |
| Latest-release probe of the Connect stack | Cloud Build (`connect-latest.yaml`) | It runs only when a manifest changes. |
| Weekly advisory sweep (`rust-security.yml`) | GitHub Actions | It runs on a schedule. |
| macOS tests (`macos.yml`) | GitHub Actions | Cloud Build has no macOS machines. |
| Release (`release.yml`) | GitHub Actions | The signing identity is the workflow itself. |
| Release verification (`release-verify.yml`) | GitHub Actions | It runs by hand after a release, and it needs macOS runners for the Homebrew check. |
| Nightly fuzz (`fuzz.yml`) | GitHub Actions | It needs a floating nightly toolchain, a matrix of one job per target, and crash artifacts that GitHub keeps. |
| Nightly formal verification (`formal.yml`) | GitHub Actions | It needs Java, Node and Apalache, which the builder image does not hold. |

Only `rust.yml`, `gates.yml`, `rust-security.yml`, `docs-lint.yml`, `proto.yml` and
`third-party-notices.yml` repeat the gate commands of Cloud Build. They run the same commands, so a result on one service predicts the
other. `scripts/test-ci-gates.py` fails when any other workflow file repeats a
gate command of Cloud Build.

### Why each workflow stays

- `rust.yml` stays because contributors read the result on GitHub. Its jobs run format, clippy, the minimum version check, doctests, the version contract and nextest. Its `Rust CI gate` job is the one GitHub check to require.
- `gates.yml` stays because it holds every other Linux gate of a pull request. Its jobs run `docs`, `cli-baseline`, `wasm`, `fuzz-smoke`, `golden`, `unsafe`, `writing`, `supply` and `ignored-lane`. Its `Gates CI gate` job is the second GitHub check to require.
- `rust-security.yml` stays because it runs on a schedule and shows the result on GitHub. It runs the commands of the `supply` job of `gates.yml`.
- `docs-lint.yml` stays because contributors read the spec and path checks on GitHub when they change a document.
- `actionlint.yml` stays because contributors read the workflow lint on GitHub when they change a workflow.
- `dependabot-auto-merge.yml` stays because it acts on GitHub pull requests of Dependabot. Cloud Build cannot do that.
- `semver.yml` stays because it needs the release tags in the git history. It runs `scripts/check-semver.sh`, which checks the public API of each published crate against the latest release tag.
- `mutants.yml` stays because it runs for hours. A pull request mutates only the changed lines, and a weekly run sweeps the security crates.
- `proto.yml` stays because the `buf` breaking check compares a pull request with its base branch on GitHub. It also runs the generated-code check.
- `release-plz.yml` stays because it opens the release pull request on GitHub. It does nothing until a maintainer enables it with a repository variable.
- `third-party-notices.yml` stays because contributors read the license check on GitHub when a dependency changes.
- `macos.yml` stays because Cloud Build has no macOS machines.
- `release.yml` stays because the signing identity is the workflow itself.
- `reproducible-build.yml` stays because it builds the release binary twice in two directories with the flags of `release.yml`, which a Cloud Build step has no need to repeat. It compares the hashes on the runner image that `release.yml` uses.
- `release-verify.yml` stays because a person starts it by hand after a release, and its Homebrew check needs a macOS runner.
- `fuzz.yml` stays because it needs a floating nightly toolchain and runs one job per target. It also keeps crash artifacts on GitHub. The `fuzz-smoke` job of `gates.yml` covers the pinned nightly.
- `formal.yml` stays because it needs Java, Node and Apalache. The builder image does not hold them, and the jobs run for hours.

## Practice in the GitHub workflows

- The token reads the repository and nothing else. A job that needs more asks for it.
- A newer push to a pull request cancels the older run.
- Every action has a full commit SHA. Every tool has one exact version.
- Every job has a time limit.
- A job that runs several gates runs all of them and fails at the end, so one run shows every failure.
- `main` runs the same workflows after each merge. A pull request that missed a failure does not hide it from `main`.
- Tests that need real timers, a real `ssh` or a large input run in the serial `ignored-lane` job, apart from the fast tests. Large tests fail more often by chance than small ones.

## Files

| File | Purpose |
|---|---|
| `Dockerfile.ci` | The toolchain image: the Rust version of `rust/rust-toolchain.toml`, protoc, sccache, cargo-about and the other tools of the remaining builds. Every tool has one exact version. |
| `builder.yaml` | Builds `Dockerfile.ci` and pushes the image. It reads the Rust version from `rust/rust-toolchain.toml`. Run it again when `Dockerfile.ci` or that file changes. |
| `supply.yaml` | The `third-party-notices`, `release-artifact-check` and `publish-dry-run` steps. |
| `connect-latest.yaml` | The `connect-latest` step. |

## Triggers

All triggers use the branch `^main$`. No pull request starts a build by itself.
A maintainer comment `/gcbrun` starts the pull request triggers for the current
head.

| Trigger | Configuration | Runs |
|---|---|---|
| `kit-supply-pr`, `kit-supply-main` | `supply.yaml` | When a manifest, the lockfile, the notices policy, the release scripts, the publish check or the `kit-bin` crate changes. |
| `kit-connect-pr` | `connect-latest.yaml` | When a manifest, a lockfile or the probe script changes. |
| `kit-connect-weekly` | `connect-latest.yaml` | Mondays at 05:23 UTC. Opt in with `ENABLE_SCHEDULED_TRIGGERS=1`. A new Connect release can break a tree that did not change. |

### Required checks

Make no Cloud Build trigger a required check. A pull request has no check
until a maintainer comments `/gcbrun`, and the path-filtered triggers leave no
check on a pull request that touches none of their paths.
The GitHub workflow `CI: macOS` runs on `main` and on demand, never on a pull
request, so it is not a required check either. The GitHub jobs `Rust CI gate`
and `Gates CI gate` run on every pull request, so a maintainer can require them.

## Compiler wrapper

Every step that compiles Rust sets `RUSTC_WRAPPER` to
`scripts/ci-rustc-wrapper.sh`. The wrapper runs `sccache`. Cargo's JSON
renderer drops raw stdout, including the signal messages that sccache prints
when a compiler dies. On failure the wrapper copies that output to stderr and
keeps the exit code.

## Secrets

The configuration files hold no secret. `sccache` and the image push use the
identity of the build service account. `scripts/test-ci-gates.py` fails when a
configuration file names a secret.

## Changing the toolchain version

`rust/rust-toolchain.toml` is the one source of the Rust version.
`scripts/toolchain-version.sh` prints it. The image build, the setup script and
the GitHub workflows call that script.

Three places cannot read the file. They are the image tag in the `_CI_IMAGE`
default of every configuration, `msrv` in `clippy.toml` and `rust-version` in
`rust/Cargo.toml`. Change the toolchain file and those places in one commit.
Then run `builder.yaml`, which fails when the image tag differs from the file.
The other configurations run the image by its digest, so a tag that moves
cannot change what runs. After each run of `builder.yaml`, read the new digest
and write it after `@` in the `_CI_IMAGE` default of `connect-latest.yaml`
and `supply.yaml`:

```sh
gcloud artifacts docker images describe \
  us-east4-docker.pkg.dev/$PROJECT_ID/docker/kit-ci:rust-<version> \
  --format='value(image_summary.digest)'
```

The date of the nightly toolchain appears in `Dockerfile.ci` and in the
`fuzz-smoke` job of `gates.yml`. `scripts/test-ci-gates.py` checks both places.
