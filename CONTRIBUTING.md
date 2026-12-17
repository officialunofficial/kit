# Contributing to kit

kit is security software. Every change meets the same review bar. This file
states that bar.

Report a vulnerability in private. Do not open a public issue. Follow
[`SECURITY.md`](SECURITY.md).

All contributors follow the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

You license your contribution under MIT OR Apache-2.0. See
[`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE). There is no
CLA.

## Where things live

| Area | Path |
|---|---|
| Rust workspace | `rust/` |
| The `kit` binary | `rust/crates/kit-bin/` |
| Objects, packs, refs, signing | `rust/crates/kit-core/` |
| Attestations | `rust/crates/kit-attest/` |
| Transports | `rust/crates/kit-transport-*/` |
| Format specs | `docs/specs/SPEC-*.md` |
| Golden vectors | `rust/tests/golden/` |
| Fuzz targets | `rust/fuzz/` |
| Check scripts | `scripts/` |

## Set up

The toolchain version is in `rust/rust-toolchain.toml`. `rustup` installs it on
the first build.

```sh
cd rust
cargo build --workspace
cargo test --workspace
```

`cargo t` runs the tests with `cargo nextest`. Install it with
`cargo install cargo-nextest --locked`.

## Checks before you commit

Run all of these. CI runs them too.

```sh
cd rust
cargo fmt --check
cargo clippy --locked --all-targets --all-features --workspace -- -D warnings
cargo test --locked --workspace
cd ..
bash scripts/check-writing.sh
bash scripts/test-check-writing.sh
bash scripts/test-check-commit-messages.sh
bash scripts/check-unsafe-safety.sh
bash scripts/check-unsafe-policy.sh
bash scripts/check-doc-paths.sh
bash scripts/test-check-doc-paths.sh
python3 -I -B scripts/check-format-constants.py
python3 -I -B scripts/check-dependency-versions.py
bash scripts/test-check-dependency-versions.sh
```

## Linux tests on a Mac

Some code and tests carry a `target_os = "linux"` condition and do not build
on macOS. On an Apple machine, run them in a Linux container with Apple's
`container` command. Prefer it to other container and virtual machine tools.

Start the service once. The first start installs a Linux kernel.

```sh
container system start --enable-kernel-install
```

Then run the tests in the `rust` image of the toolchain version. The Linux
build goes to `rust/target/linux`, apart from the macOS build.

```sh
toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust/rust-toolchain.toml)"
container run --rm --cpus 6 --memory 12g \
  -v "$PWD":/src -w /src/rust \
  -e CARGO_TARGET_DIR=/src/rust/target/linux \
  "rust:${toolchain}" cargo test --locked -p kit-transport-file
```

## Rules for code

These rules come from [`AGENTS.md`](AGENTS.md). Read that file first.

- Parse hostile input strictly. Reject malformed, non-canonical and trailing
  bytes.
- Check a limit before you allocate. Never size an allocation from a length in
  the input.
- Verify hashes, signatures and attestations before you use the data they cover.
- Never write secrets to logs, errors or test snapshots.
- Do not use `unsafe` without a `// SAFETY:` comment.
- Give each domain-separation tag, magic and predicate URI a unique value.
- Fail closed on an unknown version, algorithm or field.
- Do not vendor code. Depend on published crates.
- Add a dependency only when the code cannot do without it.
- Do not leave dead code. Do not add speculative options.
- Do not check in generated output unless a build needs it. Say why next to the
  file.

## Dependency versions

`Cargo.lock` is committed. It holds the exact version of each external crate.
CI builds with `--locked`, so a build never picks a newer version.

A published library crate must let its users resolve a dependency. So each
external requirement is a caret requirement, such as `"1.2.3"`. The lower bound
is a full version and equals the version in `Cargo.lock`. Do not write `=`,
`*`, `~` or a short version such as `"1.2"`.

All kit crates share one version. Each kit-* requirement is exact, such as
`"=0.13.0"`, and has a `path`. A dependency with a `path` and no version is valid
only in `dev-dependencies` or in a crate with `publish = false`.

The rules cover every manifest, including binary, fuzz and bench crates.
`scripts/check-dependency-versions.py` checks them. Run `cargo update --package
<name>` and then edit the lower bound to change an external version. Both
changes go in one commit.

## Rust style

Clippy enforces these rules in CI, with `rustfmt`.

- Do not call `unwrap()` outside tests. Use `expect("why this cannot fail")`
  only for a documented invariant.
- Do not use glob imports (`use foo::*`) outside test modules and preludes.
- Do not commit `todo!()` or `dbg!()`.
- Put a `// SAFETY:` comment on every `unsafe` block. State the invariant it
  relies on.
- Add a doc comment to each public item. Use comments to explain why, not what.
- Prefer small functions and early returns. Match every variant of an enum that
  the crate owns. Do not use a wildcard arm.

## Tests

- Every new behavior needs a test.
- A bug fix includes a test that fails without the fix.
- Every parser needs a fuzz target in `rust/fuzz/`.

## Format changes

A format change updates the spec and adds the golden vectors of any new version in the same commit. The
golden vectors must pass in the Rust code and in an independent reference check.
Never change a published tag, magic or constant to fix a style issue.

## Formats stay readable

Every object id and every format version that a release wrote stays readable.

- A format change adds a new version marker and a reader for the new version.
  The reader of the old version stays.
- Readers only widen. A change never makes a reader refuse bytes that it
  accepted before, and never gives an existing object a different id.
- A new version brings its own vectors under `rust/tests/golden/`. The vectors
  of the old version stay. The default test run never writes a vector. A switch that writes vectors is
  for adding the vectors of a new version, never for following a change of
  the code.
- Add each new vector to `rust/crates/kit-core/tests/formats_stay_readable.rs`,
  or to the golden test of the crate that owns the format.
- A record that a reader may drop and rebuild, such as a cache, a cursor or a
  checkpoint, is exempt. Its spec says that it is disposable.
- A change that cannot follow these rules needs the maintainers' agreement
  before it is written, and a "Breaking" line in the changelog.

## Review a design from first principles

Start with a task someone needs to finish. Ask why kit should support it.
Then ask what would break if kit did less. A familiar command, an existing
crate or a faster microbenchmark alone does not justify a design.

### Map the scope

Pin a revision and list its files with `git ls-tree -r --name-only HEAD`.
Give each path one owner. Group paths only when they share a claim and a
check. Record the paths, owner, claim, evidence and disposition. Start each
group as unreviewed. Explain every exclusion, including generated files.
A file count measures coverage only after someone checks the claims.

Review independent areas in parallel. Follow operations across boundaries.
For each handoff, ask who checks the input, which state can change and what
the caller sees on failure.

| Start with | Ask |
|---|---|
| Add, sign and verify | What identifies the bytes? Who signed them? Who trusts that signer and why? |
| Publish a ref, interrupt a write and recover | Which state must survive? Which state can kit rebuild? |
| Clone, fetch and push | Which guarantees change with the transport or incomplete history? |
| Use the CLI, library and browser bindings | Which policy belongs to the caller? Can two paths share one rule? |
| Install, update and reopen a repository | What must stay readable? How does an older reader handle new bytes? |

### Challenge one choice at a time

1. **Coordinator.** Name the user, the outcome and the minimum guarantee.
   Trace a public claim to the specification, implementation and an
   observable check. Mark missing links. Give both reviewers the same
   question and let them answer independently.
2. **Advocate.** Give the strongest reason to keep the design. Name a
   concrete case that a simpler design would lose. State what evidence
   would change your mind.
3. **Contrarian.** Ask why the need exists and why kit must meet it here.
   Try deletion, a narrower promise or reuse of an existing path. Count
   the costs that move to callers, storage, recovery or future readers.
   Name the strongest reason your alternative could fail.
4. **Critic.** Challenge both answers. Find a case where their predictions
   differ. Agree on the expected result and a decision threshold before
   running the check. Record the revision, inputs, commands, actual result
   and uncertainty. Distinguish a test you read from one you ran.
5. **Coordinator.** Decide what the evidence supports. If a material
   objection survives, swap the advocates and repeat with a new check.
   After two rounds, give a maintainer the unresolved question, dissent,
   missing evidence and next check. Never decide by vote.

Protect verification, bounded resource use, durable writes and released
readers throughout. Report suspected vulnerabilities privately under
[the security policy](SECURITY.md). Keep sensitive details out of public
review notes.

For speed claims, compare the same output and guarantees on the same
machine and workload. Include a small case and a case that stresses the
claimed benefit. Repeat cold and warm runs. Report variation, peak memory
and relevant I/O alongside time. Include setup and recovery costs.
See [Performance](docs/PERFORMANCE.md).

For format choices, compare a released reader and the candidate reader
against old and new bytes. Preserve old IDs and accepted encodings. Check
that unknown versions fail closed. Explain rollout order and what a user
can still read after rollback. Follow [Formats stay readable](#formats-stay-readable).

### Record and verify the decision

Write a short answer that a new contributor can challenge.

- **Need.** Who relies on this behavior? What must remain true?
- **Choice.** Why here? What is the smallest alternative? Who pays the cost?
- **Evidence.** What did each side predict? What happened? What remains unknown?
- **Outcome.** Keep, simplify, remove, clarify or defer. Record dissent,
  the owner and the evidence that would reopen the choice.
- **Upgrade.** What can change independently? Which readers and callers must agree?

Separate observed defects from hypotheses. Address risks to trust, data
and readability first. Reuse existing evidence for duplicate reports.
For each confirmed defect, record a reproducer, impact and acceptance
check. After a change, have the critic rerun the check and verify the
public explanation. Keep enduring rationale beside the relevant design
in the [architecture guide](docs/ARCHITECTURE.md) or specification.

Compare the closing tree with the pinned revision. Review changed paths
and affected claims. Reconcile missing and duplicate assignments. Report
reviewed, excluded and unresolved counts separately. A fresh reader should
be able to reproduce a decision, explain its cost and describe a safe
upgrade without help from its author.

## Writing

Docs, comments, commits and issues use short, active sentences in the present
tense. They use one term for one concept. They do not name phases, stages,
tickets, pull requests, trackers, tools or models. They describe what the code
does now.

## Commits

- Sign every commit.
- Make one logical change per commit.
- Write the subject as a Conventional Commits header: `type(scope): subject`. The type is `feat`, `fix`, `docs`,
  `refactor`, `perf`, `test`, `build`, `ci` or `chore`. The scope names the crate or area and is optional. Add `!` after
  the scope for a breaking change.
- Keep the header at 72 characters or fewer. Write the subject in the imperative mood.
- Write a body that explains why the change is needed.
- Add no trailer that names a tool or a model.

`scripts/check-commit-messages.py` checks the header form, the type, the header length and the trailers. It checks
the commits of a pull request only, and it skips merge commits. CI runs it. It cannot check the imperative mood, so a
reviewer does.
