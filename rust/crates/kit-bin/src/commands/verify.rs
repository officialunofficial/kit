//! `kit verify <rev>` — verify the signature on a commit, remix, or
//! signed tag.
//!
//! ```text
//! kit verify <rev> [--trusted] [--trust-roots <path>] [--full]
//! ```
//!
//! In a shallow repository `kit verify` also checks the signature of each
//! commit of the window below the revision, and prints one line that names
//! the boundary: the commits beyond it are not here, so they are neither
//! verified nor reported as unsigned (SPEC-SHALLOW §3.3). `--full` checks
//! each commit of the whole history, and fails in a shallow repository.
//!
//! By default `kit verify` only proves that the object's own embedded
//! `signer` public key produced the attached signature — it does NOT
//! check that key against any allow-list, so a signature from a freshly
//! generated attacker key verifies exactly the same as one from a key
//! the caller actually trusts. Passing `--trusted` (or
//! `--trust-roots <path>`) additionally cross-checks `signer` against
//! the trust-roots registry `kit trust add/list/remove` manages
//! (`commands/trust_roots.rs`), failing closed — exit code
//! [`exit::DATAERR`] — when the signer is not on the list, even if the
//! cryptographic signature itself is valid.
//!
//! `--trust-roots` defaults to the user-scoped
//! `$XDG_CONFIG_HOME/kit/trust-roots.toml`; an in-repo path is refused
//! unless passed explicitly (same hostile-clone defense as
//! `verify-attest`, see `docs/THREAT-MODEL.md` §5).

use std::io::Write;

use clap::Parser;
use kit_core::object::Object;
use kit_core::sign::{verify_commit, verify_remix, verify_tag};
use kit_core::store::ObjectStore;

use super::trust_roots;
use crate::clap_args;
use crate::exit;

#[derive(Debug, Parser)]
#[command(
    name = "kit verify",
    about = "Verify the signature on a commit, remix, or signed tag."
)]
struct VerifyOpts {
    /// Revision to verify: an object hash (full or short), a branch /
    /// tag name, or `HEAD`. A tag name resolves to its annotated-tag
    /// object when one exists.
    revision: String,
    /// Require the named object's signer in the trust-roots registry.
    /// Even with `--full`, ancestors need valid signatures but need not
    /// have listed signers.
    #[arg(long)]
    trusted: bool,
    /// Path to a trust-roots TOML file. Implies `--trusted`.
    #[arg(long, value_name = "PATH")]
    trust_roots: Option<String>,
    /// Also check the signature of each commit of the revision's history.
    /// Fails in a shallow repository, which does not hold the history beyond
    /// its boundary.
    #[arg(long)]
    full: bool,
}

#[must_use]
pub fn run(args: &[String]) -> u8 {
    let opts = match clap_args::parse::<VerifyOpts>("kit verify", args) {
        Ok(o) => o,
        Err(code) => return code,
    };
    let cwd = match std::env::current_dir() {
        Ok(p) => p,
        Err(e) => return emit_err(&format!("cwd: {e}"), exit::NOINPUT),
    };
    let layout = match super::resolve_layout(&cwd) {
        Ok(layout) => layout,
        Err(code) => return code,
    };
    let store = match ObjectStore::open(&layout) {
        Ok(s) => s,
        Err(e) => return emit_err(&format!("not a kit repo: {e}"), exit::GENERAL_ERROR),
    };
    let h = match libkit::revspec::resolve_revision(&store, &layout, &opts.revision) {
        Ok(h) => h,
        Err(e) => return emit_err(&format!("{e}"), exit::DATAERR),
    };
    let obj = match store.read_object(&h) {
        Ok(o) => o,
        Err(e) => return emit_err(&format!("read: {e}"), exit::NOINPUT),
    };
    let signer: [u8; 32] = match &obj {
        Object::Commit(c) => c.signer,
        Object::Remix(r) => r.signer,
        Object::Tag(t) => t.signer,
        _ => {
            return emit_err(
                "object is not a commit, remix, or signed tag",
                exit::DATAERR,
            );
        }
    };
    let res = match &obj {
        Object::Commit(c) => verify_commit(c),
        Object::Remix(r) => verify_remix(r),
        Object::Tag(t) => verify_tag(t),
        _ => unreachable!("checked above"),
    };
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = res {
        let _ = writeln!(stdout, "bad: {e}");
        return exit::DATAERR;
    }
    let history = match check_history(&layout, &store, &obj, h, opts.full) {
        Ok(history) => history,
        Err((msg, code)) => return emit_err(&msg, code),
    };

    let want_trust_check = opts.trusted || opts.trust_roots.is_some();
    if want_trust_check {
        let trust_path = match trust_roots::resolve_trust_roots_path(opts.trust_roots.as_deref()) {
            Ok(p) => p,
            Err(code) => return code,
        };
        if let Err(code) = trust_roots::warn_if_unsafe_trust_roots(
            &trust_path,
            layout.common_dir(),
            opts.trust_roots.is_some(),
        ) {
            return code;
        }
        trust_roots::note_if_missing(&trust_path);
        let entries = match trust_roots::load_entries(&trust_path) {
            Ok(e) => e,
            Err((msg, code)) => return emit_err(&msg, code),
        };
        if let Some(keyid) = trust_roots::find_ed25519_signer(&entries, &signer) {
            let _ = writeln!(
                stdout,
                "ok: signature valid, signer trusted ({})",
                trust_roots::short_keyid(keyid)
            );
            history.report(&mut stdout);
            return exit::OK;
        }
        let _ = writeln!(
            stdout,
            "bad: signature valid, but signer {} is not in the trust-roots registry ({})",
            kit_core::hash::to_hex_bytes(&signer),
            trust_path.display()
        );
        return exit::DATAERR;
    }

    let _ = writeln!(stdout, "ok: signature valid");
    history.report(&mut stdout);
    exit::OK
}

/// What the history check found below a verified object.
enum History {
    /// No history was checked: a full repository without `--full`.
    Unchecked,
    /// Each commit of the whole history checked.
    Full,
    /// Each commit of the window checked; these commits of the record are
    /// the boundary below the revision.
    Window(Vec<kit_core::hash::Hash>),
}

impl History {
    fn report(&self, out: &mut impl Write) {
        match self {
            Self::Unchecked => {}
            Self::Full => {
                let _ = writeln!(out, "ok: history verified");
            }
            Self::Window(cut) if cut.is_empty() => {
                let _ = writeln!(out, "ok: history verified");
            }
            Self::Window(cut) => {
                let ids: Vec<String> = cut
                    .iter()
                    .map(|id| kit_core::hash::to_hex(id)[..12].to_owned())
                    .collect();
                let _ = writeln!(
                    out,
                    "ok: history verified to the shallow boundary at {}; the commits beyond it are not here (kit fetch --unshallow fetches and checks them)",
                    ids.join(", ")
                );
            }
        }
    }
}

/// Check the history below `obj` as SPEC-SHALLOW §3.3 asks: the window in a
/// shallow repository, the whole history with `full`, and nothing else.
fn check_history(
    layout: &kit_core::layout::RepoLayout,
    store: &ObjectStore,
    obj: &Object,
    id: kit_core::hash::Hash,
    full: bool,
) -> Result<History, (String, u8)> {
    let boundary = kit_core::shallow::read(layout)
        .map_err(|e| (format!("shallow record: {e}"), exit::DATAERR))?;
    if full && !boundary.is_empty() {
        return Err((
            "--full needs the whole history, and this repository is shallow; run kit fetch --unshallow first".to_owned(),
            exit::DATAERR,
        ));
    }
    if !full && boundary.is_empty() {
        return Ok(History::Unchecked);
    }
    let tip = match obj {
        Object::Tag(t) if t.target_type == kit_core::object::ObjectType::Commit => t.target,
        Object::Tag(_) => return Ok(History::Unchecked),
        _ => id,
    };
    kit_sync::verify_history(layout, store, &tip)
        .map_err(|e| (format!("bad: history: {e}"), exit::DATAERR))?;
    if boundary.is_empty() {
        return Ok(History::Full);
    }
    Ok(History::Window(reached_boundary(store, &boundary, tip)))
}

/// The commits of `boundary` that a walk from `tip` reaches without
/// following the parents of a commit in `boundary`, in id order.
fn reached_boundary(
    store: &ObjectStore,
    boundary: &kit_core::shallow::Boundary,
    tip: kit_core::hash::Hash,
) -> Vec<kit_core::hash::Hash> {
    let mut seen = std::collections::HashSet::from([tip]);
    let mut queue = vec![tip];
    let mut cut = std::collections::BTreeSet::new();
    while let Some(id) = queue.pop() {
        if boundary.contains(&id) {
            cut.insert(id);
            continue;
        }
        let parents = match store.read_object(&id) {
            Ok(Object::Commit(c)) => c.parents,
            Ok(Object::Remix(r)) => r.parents,
            _ => continue,
        };
        for p in parents {
            if seen.insert(p) {
                queue.push(p);
            }
        }
    }
    cut.into_iter().collect()
}

use super::error as emit_err;

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[String]) -> Result<VerifyOpts, clap::Error> {
        let mut full: Vec<String> = vec!["kit verify".into()];
        full.extend_from_slice(args);
        VerifyOpts::try_parse_from(full)
    }

    #[test]
    fn parse_args_defaults() {
        let p = parse_args(&["HEAD".into()]).unwrap();
        assert_eq!(p.revision, "HEAD");
        assert!(!p.trusted);
        assert!(p.trust_roots.is_none());
    }

    #[test]
    fn parse_args_accepts_trusted_and_trust_roots() {
        let p = parse_args(&[
            "HEAD".into(),
            "--trusted".into(),
            "--trust-roots".into(),
            "/tmp/tr.toml".into(),
        ])
        .unwrap();
        assert!(p.trusted);
        assert_eq!(p.trust_roots.as_deref(), Some("/tmp/tr.toml"));
    }
}
