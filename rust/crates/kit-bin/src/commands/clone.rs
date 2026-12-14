//! `kit clone <url> [<dir>]` — initialise a new repo and pull from
//! the URL. The destination defaults to the final path segment of the
//! URL when `<dir>` is omitted.
//!
//! Dispatches to the same transport-open path used by `kit pull` —
//! `file://`, `https://`, `s3://`, and `ssh://` are all wired via
//! `remote_dispatch::open`. `--sparse` is implemented (behind the
//! `sparse-checkout` feature): the patterns are persisted to
//! `.kit/sparse-checkout` and a verifiable sparse checkout is performed
//! after the pull. `--depth N` makes a shallow clone (SPEC-SHALLOW): it
//! fetches N generations from each branch tip from a remote that builds
//! packs, and records the boundary in `.kit/shallow`.

use std::io::Write;
use std::path::PathBuf;

use clap::Parser;
use kit_core::refs;

use crate::clap_args;
use crate::config;
use crate::exit;
use crate::remote_dispatch;

#[derive(Debug, Parser)]
#[command(
    name = "kit clone",
    about = "Initialise a new repo and pull from a remote URL."
)]
struct CloneOpts {
    /// Fetch only N generations from each branch tip (a shallow clone), and
    /// record the boundary in `.kit/shallow`. The remote must build packs:
    /// `kit+https` or `kit+ssh`.
    #[arg(long, value_name = "N", value_parser = depth_parser())]
    depth: Option<u32>,
    /// One or more sparse-checkout patterns.
    /// Pulls the full ref set + reachable pack, then runs the
    /// verifiable sparse pipeline on the new working tree's HEAD,
    /// materialising only the matching files.
    /// Repeat the flag to add more patterns.
    #[cfg(feature = "sparse-checkout")]
    #[arg(long = "sparse", value_name = "PATTERN", num_args = 1.., conflicts_with = "no_checkout")]
    sparse: Vec<String>,
    /// Fetch and set the branch and HEAD, but write no worktree files and no
    /// index. `kit checkout <branch>` fills the worktree later.
    #[arg(short = 'n', long = "no-checkout")]
    no_checkout: bool,
    /// Check out `<branch>` instead of the remote's default branch. Must
    /// name a branch the remote actually advertises; unlike the default
    /// heuristic (current default branch, falling back to whatever the
    /// remote advertises first) this never silently substitutes another
    /// branch.
    #[arg(short = 'b', long = "branch", value_name = "NAME")]
    branch: Option<String>,
    /// Name the cloned remote `<name>` in the new repo's `.kit/config`
    /// instead of the implicit flat `default` remote (mirrors `kit
    /// remote add <name> <url>`).
    #[arg(short = 'o', long = "origin", value_name = "NAME")]
    origin: Option<String>,
    /// Remote URL (e.g. `kit+file:///abs/path`).
    url: String,
    /// Destination directory. Defaults to the final URL segment.
    dir: Option<String>,
    /// Skip Ed25519 signature verification on fetched commits/remixes/tags.
    /// Verification is ON by default and fails closed on an
    /// unsigned or invalid signature — this flag, or the user-scoped
    /// `pull.require_signed = false` config, is the only way to opt out.
    #[arg(long = "no-verify-signatures")]
    no_verify_signatures: bool,
    #[command(flatten)]
    tags: super::fetched_tags::TagFlags,
    #[command(flatten)]
    attestations: super::fetched_tags::AttestationFlags,
    /// Suppress transfer progress output on stderr.
    #[arg(short = 'q', long)]
    quiet: bool,
}

#[must_use]
#[allow(clippy::too_many_lines)] // linear flow: parse + init + pull + report
pub fn run(args: &[String]) -> u8 {
    let opts = match clap_args::parse::<CloneOpts>("kit clone", args) {
        Ok(o) => o,
        Err(code) => return code,
    };
    #[cfg(feature = "sparse-checkout")]
    if opts.depth.is_some() && !opts.sparse.is_empty() {
        return super::usage_error("kit clone: --depth cannot be used with --sparse");
    }
    // `--sparse` no longer rejects — the patterns are persisted to
    // `.kit/sparse-checkout` after the pack pull lands, and the next
    // `kit checkout` honours them. Sparse fetch over the wire is
    // wired through `kit checkout --sparse` itself.
    // A path to a closure export's manifest clones as the `kit+closure://`
    // URL of its directory, and that URL is what the config records.
    let closure = libkit::transfer::closure_url(&opts.url);
    let url = closure.as_deref().unwrap_or(&opts.url);
    let origin_name = match validate_clone_inputs(&opts) {
        Ok(name) => name,
        Err(code) => return code,
    };
    if let Ok(libkit::transfer::Scheme::File(path)) = libkit::transfer::scheme(url)
        && !is_valid_file_remote(std::path::Path::new(path))
    {
        return emit_err(
            &format!("not a kit repository or remote store: '{path}'"),
            exit::NOINPUT,
        );
    }
    let target: PathBuf = match opts.dir.as_deref() {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(derive_dir_from_url(url)),
    };
    // Resolve the worktree path once so object staging can create its
    // temporary files without resolving the current directory for each one.
    let absolute_target = match std::path::absolute(&target) {
        Ok(path) => path,
        Err(e) => {
            return emit_err(
                &format!("create {}: {e}", target.display()),
                exit::CANTCREAT,
            );
        }
    };
    // An existing destination is refused unless it is a clone of the same
    // remote that stopped before it made a branch or landed HEAD:
    // `init_clone_dir` returns that one, and the pull below resumes it. A
    // `.kit` that is a symlink is not a clone this command made.
    let existed = absolute_target.exists();
    let already_exists = || {
        emit_err(
            &format!("destination '{}' already exists", target.display()),
            exit::CANTCREAT,
        )
    };
    if existed
        && !std::fs::symlink_metadata(absolute_target.join(kit_core::store::KIT_DIR))
            .is_ok_and(|meta| meta.is_dir())
    {
        return already_exists();
    }
    // git prints this before doing any work; match the shape. Honest
    // per-object transfer progress streams on stderr during the
    // pull below, and kit's own object-transfer summary follows at the
    // end — kit does not print git's
    // Enumerating/Counting/Compressing/`Total N (delta D)` lines (see
    // docs/CLI.md).
    if !existed {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "Cloning into '{}'...", target.display());
    }
    let remote = kit_sync::CloneRemote {
        name: origin_name.clone(),
        url: url.to_string(),
        kind: scheme_of(url).unwrap_or_default().to_string(),
    };
    // A non-default `-o <name>` is a genuine named remote, persisted the way
    // `kit remote add <name> <url>` would, so the pull below (called with
    // this same name) resolves tracking refs under `refs/remotes/<name>/*`
    // consistently with what `.kit/config` records.
    let target_layout = match kit_sync::init_clone_dir(&absolute_target, &remote) {
        Ok(layout) => layout,
        Err(kit_sync::CloneInitError::AlreadyInitialized) if existed => return already_exists(),
        Err(kit_sync::CloneInitError::CreateDir { source, .. }) => {
            return emit_err(
                &format!("create {}: {source}", target.display()),
                exit::CANTCREAT,
            );
        }
        Err(e) => return emit_err(&e.to_string(), clone_init_exit_code(&e)),
    };
    if existed {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "Resuming the unfinished clone in '{}'...",
            target.display()
        );
    }

    // Clone establishes trust for a brand-new endpoint, so it
    // bypasses `open_trusted`'s credential gate — but it must still thread
    // the per-repo `ssh.*` trust-pinning keys into the spawned `ssh(1)`.
    // Routing through `open_with_config` keeps that resolution in the one
    // shared chokepoint instead of re-deriving it here. The keys are
    // user-scoped (REPO_FORBIDDEN_KEYS), so `read_or_default` against the
    // freshly-initialised destination still picks them up.
    let merged = match config::read_or_default(&target_layout) {
        Ok(merged) => merged,
        Err(e) => return emit_err(&format!("read config: {e}"), exit::CONFIG_ERROR),
    };
    // Fail closed by default: verify unless `--no-verify-signatures`
    // or the user-scoped `pull.require_signed = false` config opted out.
    // `merged` only ever carries user-scoped + built-in values here (the
    // repo config holds only `remote_endpoint`/`remote_type`: this clone
    // wrote it, or, on a resume, it is byte for byte the one it would write),
    // so a hostile remote cannot influence this via its own repo config —
    // there isn't one yet.
    let require_signed = !opts.no_verify_signatures && merged.pull_require_signed_or_default();
    let progress = crate::progress::start(
        "Unpacking objects",
        None,
        crate::progress::should_report(opts.quiet),
        opts.quiet,
    );
    let pull_outcome = match remote_dispatch::open_with_config(
        url,
        &merged,
        &target_layout,
        progress.terminal(),
    ) {
        Ok(tx) => {
            let outcome = tx
                .with_source(|source| {
                    remote_dispatch::pull_all_with_source(
                        &absolute_target,
                        source,
                        &origin_name,
                        opts.branch.as_deref(),
                        !opts.no_checkout,
                        require_signed,
                        opts.tags.fetch_tags(),
                        &merged,
                        opts.attestations.settings(&merged, url),
                        opts.depth.map(kit_sync::Depth::Exact),
                        progress.terminal(),
                    )
                })
                .and_then(|result| result);
            drop(progress);
            outcome
        }
        Err(e @ libkit::transfer::Error::Closure(_)) => {
            return emit_err(&format!("open remote: {e}"), exit::DATAERR);
        }
        Err(e) => return emit_err(&format!("open remote: {e}"), exit::PROTOCOL_ERROR),
    };
    let fetch = match pull_outcome {
        Ok(report) => report.fetch,
        Err(libkit::transfer::Error::Interrupted) => {
            return emit_err("clone: interrupted", exit::TEMPFAIL);
        }
        Err(e @ libkit::transfer::Error::UnsignedOrInvalidObject { .. }) => {
            return emit_err(&format!("pull: {e}"), exit::DATAERR);
        }
        Err(e) => return emit_err(&format!("pull: {e}"), exit::GENERAL_ERROR),
    };

    if let Err(e) = adopt_chunker(&target_layout) {
        return emit_err(&format!("clone: record the chunker: {e}"), exit::CANTCREAT);
    }

    // If `--sparse` was supplied, persist the patterns to
    // `.kit/sparse-checkout` so the next checkout honours them, and
    // run a verifiable sparse checkout against HEAD right now.
    #[cfg(feature = "sparse-checkout")]
    if !opts.sparse.is_empty()
        && let Err((msg, code)) = apply_sparse_after_clone(&absolute_target, &opts.sparse)
    {
        return emit_err(&msg, code);
    }

    let mut stderr = std::io::stderr().lock();
    super::fetched_tags::print_new(&fetch, &mut stderr);
    // A refused tag fails the clone only after the branches and the
    // checkout are in place.
    let code = super::fetched_tags::print_problems(&fetch, &mut stderr);
    let _ = writeln!(
        stderr,
        "cloned {} ref(s) from {url} into {}",
        fetch.branches_fetched,
        target.display()
    );
    code
}

/// Persist the supplied sparse patterns to `.kit/sparse-checkout` and
/// drive a verifiable sparse re-materialise against the freshly-cloned
/// HEAD. Mirrors the inline sparse path used by `kit checkout
/// --sparse`, but the entry point is "we just landed a full clone".
#[cfg(feature = "sparse-checkout")]
fn apply_sparse_after_clone(
    target: &std::path::Path,
    patterns: &[String],
) -> Result<(), (String, u8)> {
    use crate::sparse_cache::{SparseBuildError, SparseOutcome, load_or_build};
    use kit_core::object::Object as CoreObject;
    use kit_core::ops::restore::{
        RestoreOptions, parse_sparse_patterns, restore_tree_to_worktree_with, write_sparse_checkout,
    };
    use kit_core::store::ObjectStore;
    use std::path::PathBuf as StdPathBuf;

    let layout = kit_core::layout::discover(target)
        .map_err(|e| (format!("worktree discovery: {e}"), exit::DATAERR))?;

    // Persist patterns to .kit/sparse-checkout for follow-up commands.
    let pat_refs: Vec<&str> = patterns.iter().map(String::as_str).collect();
    write_sparse_checkout(&layout, &pat_refs)
        .map_err(|e| (format!("write sparse-checkout: {e}"), exit::CANTCREAT))?;

    // Open store, resolve HEAD → tree.
    let store = ObjectStore::open(&layout)
        .map_err(|e| (format!("open store: {e}"), exit::GENERAL_ERROR))?;
    let head = match kit_core::refs::resolve_head(&layout) {
        Ok(Some(h)) => h,
        Ok(None) => return Ok(()), // fresh, no HEAD → nothing to materialise
        Err(e) => return Err((format!("resolve HEAD: {e}"), exit::GENERAL_ERROR)),
    };
    let tree_hash = match store.read_object(&head) {
        Ok(CoreObject::Commit(c)) => c.tree_hash,
        Ok(CoreObject::Remix(r)) => r.tree_hash,
        Ok(_) => return Err(("HEAD is not a commit".into(), exit::DATAERR)),
        Err(e) => return Err((format!("read HEAD: {e}"), exit::GENERAL_ERROR)),
    };

    let tree = match store.read_object(&tree_hash) {
        Ok(CoreObject::Tree(t)) => t,
        Ok(_) => return Err(("HEAD tree not a tree".into(), exit::DATAERR)),
        Err(e) => return Err((format!("read tree: {e}"), exit::GENERAL_ERROR)),
    };

    // Preserve the CLI grammar verbatim. Unsupported sparse prefixes use the
    // authenticated full metadata already loaded above.
    let filter: Vec<StdPathBuf> = patterns.iter().map(StdPathBuf::from).collect();
    match load_or_build(&layout, &tree, &filter) {
        Ok(SparseOutcome::CacheHit | SparseOutcome::FullMetadata) => {}
        Ok(SparseOutcome::Built { store_error }) => {
            if let Some(e) = store_error {
                let mut stderr = std::io::stderr().lock();
                let _ = writeln!(stderr, "warning: sparse cache write failed: {e}");
            }
        }
        Err(SparseBuildError::Build(e)) => {
            return Err((format!("sparse build: {e}"), exit::GENERAL_ERROR));
        }
        Err(SparseBuildError::VerifyFailed) => {
            return Err((
                "sparse build produced a manifest that fails verify".into(),
                exit::GENERAL_ERROR,
            ));
        }
    }

    let joined = patterns.join("\n");
    let restore_opts = RestoreOptions {
        clean: true,
        sparse_patterns: Some(parse_sparse_patterns(&joined)),
    };
    restore_tree_to_worktree_with(
        &store,
        &tree_hash,
        None,
        target,
        &restore_opts,
        &crate::restore_fanout::read_chunks_fanout,
    )
    .map_err(|e| (format!("restore: {e}"), exit::CANTCREAT))?;
    Ok(())
}

/// The exit status of a failed destination setup, as the pre-extraction
/// code returned for each step.
fn clone_init_exit_code(error: &kit_sync::CloneInitError) -> u8 {
    use kit_sync::CloneInitError as E;
    match error {
        E::CreateDir { .. } | E::Store(_) | E::Refs(_) | E::WriteConfig(_) => exit::CANTCREAT,
        E::Discover(_) => exit::DATAERR,
        // `validate_clone_inputs` rejects these first with the same code.
        E::InvalidRemote(_) => exit::PROTOCOL_ERROR,
        // `AlreadyInitialized` and any later variant.
        _ => exit::GENERAL_ERROR,
    }
}

/// The values of a depth flag: from 1 to 2^31 - 1 (SPEC-SHALLOW §8.2).
pub(super) fn depth_parser() -> clap::builder::RangedI64ValueParser<u32> {
    clap::value_parser!(u32).range(1..=i64::from(kit_core::shallow::MAX_DEPTH))
}

fn is_valid_file_remote(path: &std::path::Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    if path.join("refs").is_dir()
        || path.join("packs").is_dir()
        || path.join("objects").is_dir()
        || path.join("format").is_file()
    {
        return true;
    }
    let dot_kit = path.join(kit_core::store::KIT_DIR);
    dot_kit.is_dir() && (dot_kit.join("format").is_file() || dot_kit.join("objects").is_dir())
}

fn derive_dir_from_url(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let stripped = last
        .strip_suffix(".kit")
        .or_else(|| last.strip_suffix(".closure"))
        .unwrap_or(last);
    if stripped.is_empty() {
        "repo".to_string()
    } else {
        stripped.to_string()
    }
}

fn scheme_of(url: &str) -> Option<&'static str> {
    for (prefix, kind) in [
        ("kit+file://", "file"),
        ("kit+https://", "http"),
        ("kit+s3://", "s3"),
        ("kit+ssh://", "ssh"),
        ("kit+memory://", "memory"),
        ("kit+closure://", "closure"),
    ] {
        if url.starts_with(prefix) {
            return Some(kind);
        }
    }
    None
}

/// Validate `--url`, `-o`/`--origin`, and `-b`/`--branch` before any
/// filesystem or config side effect. `-o`/`--origin` names the remote
/// that gets persisted to the new repo's `.kit/config`; `-b`/`--branch`
/// selects which advertised branch to land HEAD on. Both flow into
/// config/ref writes, so they get the same config-injection guard as
/// the URL, plus their own shape checks. Returns the resolved origin
/// name (`"default"` when `-o` was not given) on success.
fn validate_clone_inputs(opts: &CloneOpts) -> Result<String, u8> {
    let url = opts.url.as_str();
    // Reject control characters (newline et al.) before the URL is
    // persisted to `.kit/config` via `config::write` (which emits values
    // raw) — a newline would inject extra `key = value` lines into the
    // config (config injection). Mirrors the `kit remote add` check.
    if config::validate_value(url).is_err() {
        return Err(emit_err(
            &format!("invalid remote URL '{url}': contains control characters"),
            exit::PROTOCOL_ERROR,
        ));
    }
    let origin_name = match opts.origin.as_deref() {
        Some(name) => {
            validate_origin_name(name)?;
            name.to_owned()
        }
        None => config::DEFAULT_REMOTE_NAME.to_owned(),
    };
    if let Some(branch) = opts.branch.as_deref() {
        if config::validate_value(branch).is_err() {
            return Err(emit_err(
                &format!("invalid branch name '{branch}': contains control characters"),
                exit::PROTOCOL_ERROR,
            ));
        }
        if !refs::validate_ref_name(branch) {
            return Err(emit_err(
                &format!("invalid branch name '{branch}': not a valid ref name"),
                exit::PROTOCOL_ERROR,
            ));
        }
    }
    Ok(origin_name)
}

/// Validate a `-o`/`--origin` name. Unlike `kit remote add`'s
/// `validate_remote_name`, the reserved name `default` IS accepted here
/// — it is the (also valid) way to spell "use the flat default remote",
/// matching clone's pre-flag behaviour. Any other name must be a
/// dot-free ref-safe name, same as a named `remote add`, since it
/// becomes a `remote.<name>.*` config key and a
/// `refs/remotes/<name>/*` path component.
fn validate_origin_name(name: &str) -> Result<(), u8> {
    if config::validate_value(name).is_err() {
        return Err(emit_err(
            &format!("invalid remote name '{name}': contains control characters"),
            exit::PROTOCOL_ERROR,
        ));
    }
    if name != config::DEFAULT_REMOTE_NAME
        && (!kit_core::refs::validate_ref_name(name) || name.contains('.'))
    {
        return Err(emit_err(
            &format!(
                "invalid remote name '{name}': must be a dot-free ref-safe name \
                 (or the reserved `default`)"
            ),
            exit::PROTOCOL_ERROR,
        ));
    }
    Ok(())
}

use super::error as emit_err;

/// Make the clone write with the chunker that the files at `HEAD` were cut
/// with, so each file's history keeps one chunker. A `HEAD` without chunked
/// files, or an unborn one, gets the default of `kit init`, `FastCDC` v2.
fn adopt_chunker(layout: &kit_core::layout::RepoLayout) -> Result<(), String> {
    let mut store = kit_core::store::ObjectStore::open(layout).map_err(|e| e.to_string())?;
    let head = kit_core::refs::resolve_head(layout).map_err(|e| e.to_string())?;
    let found = match head {
        Some(head) => store.chunker_of_head(&head).map_err(|e| e.to_string())?,
        None => None,
    };
    store
        .set_chunker(
            layout,
            found.unwrap_or(kit_core::chunker::Chunker::FastCdcV2),
        )
        .map_err(|e| e.to_string())
}
