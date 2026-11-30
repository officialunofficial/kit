//! `kit config` — show or set values.
//!
//! Most keys live in the per-repo `<repo>/.kit/config`. Security-
//! sensitive keys (see [`config::REPO_FORBIDDEN_KEYS`]) live in the
//! user-scoped `$XDG_CONFIG_HOME/kit/config` and are written there
//! when set via this command. Unknown keys are rejected.

use std::borrow::Cow;
use std::io::Write;

use clap::{Parser, ValueEnum};
use kit_core::chunker::Chunker;
use kit_core::layout::RepoLayout;
use kit_core::store::ObjectStore;

use crate::clap_args;
use crate::config::{self, Config};
use crate::exit;
use crate::format;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ConfigFormat {
    Default,
    Json,
}

#[derive(Debug, Parser)]
#[command(name = "kit config", about = "Show or set configuration values.")]
struct ConfigOpts {
    /// Output format for the show forms.
    #[arg(long, value_enum, default_value = "default")]
    format: ConfigFormat,
    /// Remove `<KEY>` instead of showing or setting it. Deletes from
    /// whichever scope a `set` of that key would use — the repo layer
    /// for a repo-safe key, the user-scoped layer for a
    /// `REPO_FORBIDDEN_KEYS` key — unless overridden by `--local` /
    /// `--global`. Takes no positional arguments.
    #[arg(long, value_name = "KEY")]
    unset: Option<String>,
    /// Force the repo-scoped layer (`<repo>/.kit/config`) for `--unset`
    /// or a `<key> <value>` set. Refused for a `REPO_FORBIDDEN_KEYS` key
    /// — those must never be storable in a clone-traveling repo config.
    #[arg(long, conflicts_with = "global")]
    local: bool,
    /// Force the user-scoped layer (`$XDG_CONFIG_HOME/kit/config`) for
    /// `--unset` or a `<key> <value>` set, even for a key that would
    /// otherwise be repo-safe.
    #[arg(long, conflicts_with = "local")]
    global: bool,
    /// Print `<key> <value>` for every key with a value whose name matches
    /// this regular expression, such as `alias.`.
    #[arg(long = "get-regexp", value_name = "REGEX", conflicts_with = "unset")]
    get_regexp: Option<String>,
    /// Optional `<key>` to show, or `<key> <value>` pair to set.
    args: Vec<String>,
}

#[must_use]
#[allow(clippy::too_many_lines)] // one flat set/show/unset dispatch
pub fn run(args: &[String]) -> u8 {
    let opts = match clap_args::parse::<ConfigOpts>("kit config", args) {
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
    if let Some(raw_key) = opts.args.first()
        && config::normalize_config_key(raw_key) == CHUNKER_KEY
    {
        if opts.global {
            return emit_err(
                "chunker is a property of the repository; it cannot be set with --global",
                exit::CONFIG_ERROR,
            );
        }
        return match opts.args.get(1..) {
            Some([]) => show_chunker(&layout, json_format(&opts)),
            Some([value]) => set_chunker(&layout, value),
            _ => super::usage_error("too many arguments for kit config chunker"),
        };
    }
    if opts
        .unset
        .as_deref()
        .is_some_and(|key| config::normalize_config_key(key) == CHUNKER_KEY)
    {
        return emit_err(
            "chunker cannot be unset; set it to fastcdc-v1 or fastcdc-v2",
            exit::CONFIG_ERROR,
        );
    }
    // Read both layers: the merged view drives `show`, but a write must
    // persist ONLY the repo layer — serializing the merged config would
    // copy user-scoped values (e.g. a private `user.email`) into
    // `.kit/config`, which travels with clones.
    let layered = match config::read_layered(&layout) {
        Ok(l) => l,
        Err(e) => return emit_err(&format!("config: {e}"), exit::CONFIG_ERROR),
    };
    let json = json_format(&opts);

    if let Some(pattern) = opts.get_regexp.as_deref() {
        if !opts.args.is_empty() {
            return super::usage_error("kit config --get-regexp takes no positional arguments");
        }
        return get_regexp(&layered.merged, pattern);
    }

    if let Some(raw_key) = opts.unset.as_deref() {
        if !opts.args.is_empty() {
            return super::usage_error("kit config --unset takes no positional arguments");
        }
        return run_unset(&layout, raw_key, opts.local, opts.global);
    }

    match opts.args.len() {
        0 => return show_all(&layered.merged, json),
        1 => {
            return show_one(
                &layered.merged,
                &config::normalize_config_key(&opts.args[0]),
                json,
            );
        }
        2 => {}
        _ => {
            return super::usage_error(&format!(
                "too many arguments: expected 0, 1, or 2 positional args, got {}",
                opts.args.len()
            ));
        }
    }
    // Git treats config section + variable names case-insensitively
    // (`User.Name` == `user.name`), but subsection names (`remote.<name>`,
    // `branch.<branch>`) are case-sensitive. Normalize before every
    // downstream check — crucially BEFORE `REPO_FORBIDDEN_KEYS`, so a
    // case-variant like `User.Identity` can never bypass the spoof guard
    // and land in the repo layer.
    let key_normalized = config::normalize_config_key(&opts.args[0]);
    let key = key_normalized.as_str();
    let value = opts.args[1].as_str();
    if key == "admission_helper" && !std::path::Path::new(value).is_absolute() {
        return emit_err(
            "admission_helper must be an absolute path",
            exit::CONFIG_ERROR,
        );
    }
    if remote_admission_name(key).is_some() {
        for header in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let bearer = std::env::var("KIT_API_TOKEN").is_ok_and(|s| !s.is_empty());
            if kit_transport_connect::admission::is_reserved(header, bearer) {
                return emit_err(
                    &format!("reserved admission header `{header}`"),
                    exit::CONFIG_ERROR,
                );
            }
        }
    }
    if let Err(e) = config::validate_value(value) {
        return emit_err(&format!("invalid value: {e}"), exit::CONFIG_ERROR);
    }
    if let Some(name) = key.strip_prefix(config::ALIAS_PREFIX) {
        if !config::valid_alias_name(name) {
            return emit_err(
                &format!("invalid alias name `{name}`: use letters, digits and `-`"),
                exit::CONFIG_ERROR,
            );
        }
        if let Err(e) = config::split_alias(value) {
            return emit_err(&format!("{key}: {e}"), exit::CONFIG_ERROR);
        }
        if crate::is_builtin(name) {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(
                stderr,
                "warning: `{name}` is a built-in command, which always wins; the alias is ignored"
            );
        }
    }
    if key == "grant.webauthn_rp"
        && let Err(e) = crate::grants::parse_relying_parties(&[value.to_owned()])
    {
        return emit_err(&format!("{key}: {e}"), exit::CONFIG_ERROR);
    }
    let normalized_value = if matches!(
        key,
        "fetch.attestations"
            | "gc.auto"
            | "push.attestations"
            | "rebase.autosquash"
            | "rebase.updaterefs"
            | "rerere.autoupdate"
            | "rerere.enabled"
    ) {
        let value = value.to_ascii_lowercase();
        if !matches!(value.as_str(), "true" | "false") {
            return emit_err(&format!("{key} must be true or false"), exit::CONFIG_ERROR);
        }
        value
    } else if matches!(key, "gc.rerereresolved" | "gc.rerereunresolved") {
        if value.parse::<u64>().is_err() {
            return emit_err(
                &format!("{key} must be a whole number of days"),
                exit::CONFIG_ERROR,
            );
        }
        value.to_owned()
    } else if key == "user.identity" {
        match config::expand_user_identity(value) {
            Ok(v) => v,
            Err(e) => return emit_err(&format!("{key}: {e}"), exit::CONFIG_ERROR),
        }
    } else {
        value.to_owned()
    };
    // Path-traversal validation for any key whose value is a filesystem
    // path. Catches `..` even on the user-scoped path.
    if is_path_key(key)
        && let Err(e) = config::validate_key_path(&normalized_value)
    {
        return emit_err(&format!("{e}"), exit::CONFIG_ERROR);
    }
    let forbidden = config::is_repo_forbidden_key(key);
    if opts.local && forbidden {
        return emit_err(
            &format!(
                "config key `{key}` cannot be stored in the repo (--local); it is user-scoped only"
            ),
            exit::CONFIG_ERROR,
        );
    }
    // `--global` forces the user-scoped layer even for an otherwise
    // repo-safe key; a bare `forbidden` key always goes there regardless
    // of flags (that's the whole point of `REPO_FORBIDDEN_KEYS`); `--local`
    // is only meaningful (and already validated above) for repo-safe keys,
    // where it's a no-op since that's the default.
    if forbidden || opts.global {
        return write_user_scoped(key, &normalized_value);
    }
    // Apply to the repo layer only and persist that — never the merged
    // config — so user-scoped values are not materialized into the repo
    // file (see the scope note above). The layer is read again under the
    // config lock, so a change made by another `kit` command at the same
    // time is kept.
    let _lock = match config::lock(&layout) {
        Ok(lock) => lock,
        Err(e) => return emit_err(&format!("config: {e}"), exit::CONFIG_ERROR),
    };
    let mut repo_cfg = match config::read_layered(&layout) {
        Ok(l) => l.repo,
        Err(e) => return emit_err(&format!("config: {e}"), exit::CONFIG_ERROR),
    };
    if let Err(code) = apply(&mut repo_cfg, key, &normalized_value) {
        return code;
    }
    match config::write(&layout, &repo_cfg) {
        Ok(()) => exit::OK,
        Err(e) => emit_err(&format!("write config: {e}"), exit::CANTCREAT),
    }
}

/// `kit config --unset <key>` — delete `<key>` from the scope a `set`
/// of it would use (or the scope forced by `--local`/`--global`).
/// Idempotent: unsetting an already-absent key is a silent success,
/// like `rm -f`, not an error — only an unknown key name is rejected.
fn run_unset(
    layout: &kit_core::layout::RepoLayout,
    raw_key: &str,
    local: bool,
    global: bool,
) -> u8 {
    let key_normalized = config::normalize_config_key(raw_key);
    let key = key_normalized.as_str();
    if lookup(&Config::default(), key).is_none() {
        return emit_err(&format!("unknown config key: {key}"), exit::CONFIG_ERROR);
    }
    let forbidden = config::is_repo_forbidden_key(key);
    if local && forbidden {
        return emit_err(
            &format!(
                "config key `{key}` cannot be unset from the repo (--local); it is user-scoped only"
            ),
            exit::CONFIG_ERROR,
        );
    }
    if forbidden || global {
        return match config::remove_user_kv(key) {
            Ok(removed) => {
                if removed {
                    let mut stderr = std::io::stderr().lock();
                    let _ = writeln!(
                        stderr,
                        "removed `{key}` from user-scoped config at {}",
                        config::user_config_display()
                    );
                }
                exit::OK
            }
            Err(e) => emit_err(
                &format!(
                    "remove user config at {}: {e}",
                    config::user_config_display()
                ),
                exit::CANTCREAT,
            ),
        };
    }
    let _lock = match config::lock(layout) {
        Ok(lock) => lock,
        Err(e) => return emit_err(&format!("config: {e}"), exit::CONFIG_ERROR),
    };
    let mut repo_cfg = match config::read_layered(layout) {
        Ok(l) => l.repo,
        Err(e) => return emit_err(&format!("config: {e}"), exit::CONFIG_ERROR),
    };
    match unset_repo_key(&mut repo_cfg, key) {
        Ok(_removed) => {}
        Err(code) => return code,
    }
    match config::write(layout, &repo_cfg) {
        Ok(()) => exit::OK,
        Err(e) => emit_err(&format!("write config: {e}"), exit::CANTCREAT),
    }
}

/// Clear a repo-safe key from the in-memory `Config`, mirroring
/// [`apply`]'s key match but removing instead of setting. Only
/// repo-safe keys are reachable here — [`run_unset`] routes
/// `REPO_FORBIDDEN_KEYS` keys to the user-scoped removal path before
/// this is called. Returns whether the key had a value to remove
/// (informational only — [`run_unset`] treats both outcomes as
/// success).
fn unset_repo_key(cfg: &mut Config, key: &str) -> Result<bool, u8> {
    fn take_nonempty(field: &mut String) -> bool {
        if field.is_empty() {
            false
        } else {
            field.clear();
            true
        }
    }
    match key {
        "default_branch" => Ok(take_nonempty(&mut cfg.default_branch)),
        "durability.objects" => Ok(take_nonempty(&mut cfg.durability_objects)),
        "fetch.attestations" => Ok(take_nonempty(&mut cfg.fetch_attestations)),
        "gc.auto" => Ok(take_nonempty(&mut cfg.gc_auto)),
        "push.attestations" => Ok(take_nonempty(&mut cfg.push_attestations)),
        "rebase.autosquash" => Ok(take_nonempty(&mut cfg.rebase_autosquash)),
        "rebase.updaterefs" => Ok(take_nonempty(&mut cfg.rebase_update_refs)),
        "rerere.enabled" => Ok(take_nonempty(&mut cfg.rerere_enabled)),
        "rerere.autoupdate" => Ok(take_nonempty(&mut cfg.rerere_auto_update)),
        "gc.rerereresolved" => Ok(take_nonempty(&mut cfg.gc_rerere_resolved)),
        "gc.rerereunresolved" => Ok(take_nonempty(&mut cfg.gc_rerere_unresolved)),
        "remote_endpoint" => Ok(take_nonempty(&mut cfg.remote_endpoint)),
        "remote_bucket" => Ok(take_nonempty(&mut cfg.remote_bucket)),
        "remote_type" => Ok(take_nonempty(&mut cfg.remote_type)),
        "transport_auth" => Ok(take_nonempty(&mut cfg.transport_auth)),
        "http.sslcainfo" => Ok(take_nonempty(&mut cfg.http_ssl_ca_info)),
        _ => Err(emit_err(
            &format!("unknown config key: {key}"),
            exit::CONFIG_ERROR,
        )),
    }
}

fn is_path_key(key: &str) -> bool {
    matches!(
        key,
        "signing_key"
            | "ssh.user_known_hosts_file"
            | "ssh.identity_file"
            | "attest.external_signer_path"
            | "attest.secp256k1_key_path"
            | "attest.p256_key_path"
    )
}

fn remote_admission_name(key: &str) -> Option<&str> {
    let name = key
        .strip_prefix("remote.")?
        .strip_suffix(".admission_headers")?;
    (!name.is_empty() && !name.contains('.') && kit_core::refs::validate_ref_name_grammar(name))
        .then_some(name)
}

fn write_user_scoped(key: &str, value: &str) -> u8 {
    match config::write_user_kv(key, value) {
        Ok(()) => {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(
                stderr,
                "wrote `{key}` to user-scoped config at {}",
                config::user_config_display()
            );
            exit::OK
        }
        Err(e) => emit_err(
            &format!(
                "write user config at {}: {e}",
                config::user_config_display()
            ),
            exit::CANTCREAT,
        ),
    }
}

/// Apply a key/value to the in-memory `Config`. Only repo-safe keys
/// are reachable here — security-sensitive keys (including
/// `user.identity`) are intercepted by [`run`] via `REPO_FORBIDDEN_KEYS`
/// and routed to user-scoped storage before this is called.
fn apply(cfg: &mut Config, key: &str, value: &str) -> Result<(), u8> {
    match key {
        "default_branch" => value.clone_into(&mut cfg.default_branch),
        "fetch.attestations" => value.clone_into(&mut cfg.fetch_attestations),
        "gc.auto" => value.clone_into(&mut cfg.gc_auto),
        "push.attestations" => value.clone_into(&mut cfg.push_attestations),
        "rebase.autosquash" => value.clone_into(&mut cfg.rebase_autosquash),
        "rebase.updaterefs" => value.clone_into(&mut cfg.rebase_update_refs),
        "rerere.enabled" => value.clone_into(&mut cfg.rerere_enabled),
        "rerere.autoupdate" => value.clone_into(&mut cfg.rerere_auto_update),
        "gc.rerereresolved" => value.clone_into(&mut cfg.gc_rerere_resolved),
        "gc.rerereunresolved" => value.clone_into(&mut cfg.gc_rerere_unresolved),
        // SPEC-OBJECTS §10.1 durability escape hatch. Validated at the
        // set boundary, so a typo can't silently leave the user on the
        // batched default when they asked for the strict per-object schedule.
        "durability.objects" => match value.trim().to_ascii_lowercase().as_str() {
            "" | "batch" | "per-object" | "per_object" => {
                value.clone_into(&mut cfg.durability_objects);
            }
            _ => {
                return Err(emit_err(
                    &format!(
                        "invalid value for durability.objects: `{value}` (expected `batch` or `per-object`)"
                    ),
                    exit::CONFIG_ERROR,
                ));
            }
        },
        "remote_endpoint" => value.clone_into(&mut cfg.remote_endpoint),
        "remote_bucket" => value.clone_into(&mut cfg.remote_bucket),
        "remote_type" => value.clone_into(&mut cfg.remote_type),
        "http.sslcainfo" => value.clone_into(&mut cfg.http_ssl_ca_info),
        // Write-auth mode for `kit+https://`/`kit+http://` remotes — see
        // `Config::transport_auth`'s doc comment. Validated here, as the
        // config loader does, so a typo doesn't silently leave `kit push`
        // on bearer-only auth when the user asked for signed envelopes.
        "transport_auth" => match value.trim().to_ascii_lowercase().as_str() {
            "" | "bearer" | "envelope" => value.clone_into(&mut cfg.transport_auth),
            _ => {
                return Err(emit_err(
                    &format!(
                        "invalid value for transport_auth: `{value}` (expected `bearer` or `envelope`)"
                    ),
                    exit::CONFIG_ERROR,
                ));
            }
        },
        _ => {
            return Err(emit_err(
                &format!("unknown config key: {key}"),
                exit::CONFIG_ERROR,
            ));
        }
    }
    Ok(())
}

/// Stable schema for the JSON form: every key the CLI knows about,
/// paired with its value. Keys are emitted in alphabetical order so
/// the output is deterministic and easy to snapshot-test.
const CONFIG_KEYS: &[&str] = &[
    "admission_helper",
    "attest.default_algorithm",
    "attest.external_signer_args",
    "attest.external_signer_path",
    "attest.external_signer_timeout_secs",
    "attest.p256_key_path",
    "attest.secp256k1_key_path",
    "attest.signer",
    "default_branch",
    "durability.objects",
    "fetch.attestations",
    "gc.auto",
    "gc.rerereresolved",
    "gc.rerereunresolved",
    "push.attestations",
    "grant.webauthn_rp",
    "rebase.autosquash",
    "rebase.updaterefs",
    "http.sslcainfo",
    "key.backend",
    "key.default_ref",
    "key.ed25519_ref",
    "key.p256_ref",
    "key.secp256k1_ref",
    "remote_bucket",
    "remote_endpoint",
    "remote_type",
    "rerere.autoupdate",
    "rerere.enabled",
    "signer",
    "signing_key",
    "ssh.identity_file",
    "ssh.strict_host_key_checking",
    "ssh.user_known_hosts_file",
    "transport_auth",
    "trusted_remote_endpoint",
    "user.identity",
];

/// `kit config --get-regexp <regex>`: each key with a value whose name
/// matches, as `<key> <value>`. Nothing matching exits 1, as in git.
fn get_regexp(cfg: &Config, pattern: &str) -> u8 {
    let matcher = match libkit::grep::Matcher::new(&[pattern], libkit::grep::Options::default()) {
        Ok(m) => m,
        Err(e) => return super::usage_error(&format!("invalid --get-regexp pattern: {e}")),
    };
    let mut rows: Vec<(String, String)> = CONFIG_KEYS
        .iter()
        .filter_map(|k| lookup(cfg, k).map(|v| ((*k).to_owned(), v.into_owned())))
        .chain(
            cfg.aliases
                .iter()
                .map(|(name, v)| (format!("{}{name}", config::ALIAS_PREFIX), v.clone())),
        )
        .filter(|(k, v)| !v.is_empty() && matcher.selects(k.as_bytes()))
        .collect();
    rows.sort();
    if rows.is_empty() {
        return exit::GENERAL_ERROR;
    }
    let mut stdout = std::io::stdout().lock();
    for (k, v) in rows {
        let _ = writeln!(stdout, "{k} {}", format::safe_text(&v));
    }
    exit::OK
}

fn lookup<'a>(cfg: &'a Config, key: &str) -> Option<Cow<'a, str>> {
    if let Some(name) = key.strip_prefix(config::ALIAS_PREFIX) {
        return config::valid_alias_name(name)
            .then(|| Cow::Borrowed(cfg.aliases.get(name).map_or("", String::as_str)));
    }
    if let Some(name) = remote_admission_name(key) {
        return Some(Cow::Borrowed(
            cfg.remote_admission_headers
                .get(name)
                .map_or("", String::as_str),
        ));
    }
    match key {
        "admission_helper" => Some(Cow::Borrowed(&cfg.admission_helper)),
        "user.identity" => Some(Cow::Borrowed(&cfg.user_identity)),
        "trusted_remote_endpoint" => Some(Cow::Borrowed(&cfg.trusted_remote_endpoint)),
        "signing_key" => Some(Cow::Borrowed(&cfg.signing_key)),
        "default_branch" => Some(Cow::Borrowed(&cfg.default_branch)),
        "gc.auto" => Some(Cow::Borrowed(if cfg.gc_auto_enabled() {
            "true"
        } else {
            "false"
        })),
        "durability.objects" => Some(Cow::Borrowed(&cfg.durability_objects)),
        "fetch.attestations" => Some(Cow::Borrowed(&cfg.fetch_attestations)),
        "push.attestations" => Some(Cow::Borrowed(&cfg.push_attestations)),
        "rebase.autosquash" => Some(Cow::Borrowed(if cfg.rebase_autosquash_enabled() {
            "true"
        } else {
            "false"
        })),
        "rebase.updaterefs" => Some(Cow::Borrowed(if cfg.rebase_update_refs_enabled() {
            "true"
        } else {
            "false"
        })),
        "rerere.enabled" => Some(Cow::Borrowed(if cfg.rerere_enabled() {
            "true"
        } else {
            "false"
        })),
        "rerere.autoupdate" => Some(Cow::Borrowed(if cfg.rerere_auto_update_enabled() {
            "true"
        } else {
            "false"
        })),
        "gc.rerereresolved" => Some(Cow::Owned(cfg.gc_rerere_resolved_days().to_string())),
        "gc.rerereunresolved" => Some(Cow::Owned(cfg.gc_rerere_unresolved_days().to_string())),
        "remote_endpoint" => Some(Cow::Borrowed(&cfg.remote_endpoint)),
        "remote_bucket" => Some(Cow::Borrowed(&cfg.remote_bucket)),
        "remote_type" => Some(Cow::Borrowed(&cfg.remote_type)),
        "http.sslcainfo" => Some(Cow::Borrowed(&cfg.http_ssl_ca_info)),
        "transport_auth" => Some(Cow::Borrowed(&cfg.transport_auth)),
        "grant.webauthn_rp" => Some(Cow::Owned(cfg.grant_webauthn_rp.join("|"))),
        "ssh.strict_host_key_checking" => Some(Cow::Borrowed(&cfg.ssh_strict_host_key_checking)),
        "ssh.user_known_hosts_file" => Some(Cow::Borrowed(&cfg.ssh_user_known_hosts_file)),
        "ssh.identity_file" => Some(Cow::Borrowed(&cfg.ssh_identity_file)),
        "signer" => Some(Cow::Borrowed(&cfg.signer)),
        "key.backend" => Some(Cow::Borrowed(cfg.key.backend_or_fallback())),
        "key.default_ref" => Some(Cow::Borrowed(cfg.key.default_ref_or_fallback())),
        "key.ed25519_ref" => Some(Cow::Borrowed(cfg.key.ed25519_ref_or_fallback())),
        "key.secp256k1_ref" => Some(Cow::Borrowed(cfg.key.secp256k1_ref_or_fallback())),
        "key.p256_ref" => Some(Cow::Borrowed(cfg.key.p256_ref_or_fallback())),
        "attest.default_algorithm" => {
            Some(Cow::Borrowed(cfg.attest.default_algorithm_or_fallback()))
        }
        "attest.external_signer_args" => {
            Some(Cow::Owned(cfg.attest.external_signer_args.join("|")))
        }
        "attest.external_signer_path" => Some(Cow::Borrowed(&cfg.attest.external_signer_path)),
        "attest.external_signer_timeout_secs" => Some(Cow::Owned(
            cfg.attest
                .external_signer_timeout_secs
                .map_or_else(String::new, |s| s.to_string()),
        )),
        "attest.secp256k1_key_path" => {
            Some(Cow::Borrowed(cfg.attest.secp256k1_key_path_or_default()))
        }
        "attest.p256_key_path" => Some(Cow::Borrowed(cfg.attest.p256_key_path_or_default())),
        "attest.signer" => Some(Cow::Borrowed(cfg.attest.signer_or_fallback())),
        _ => None,
    }
}

fn show_all(cfg: &Config, json: bool) -> u8 {
    let mut stdout = std::io::stdout().lock();
    if json {
        // Flat object with every known key. Unset values render as
        // empty strings, matching the default-mode behaviour.
        let _ = stdout.write_all(b"{");
        for (i, key) in CONFIG_KEYS.iter().enumerate() {
            if i > 0 {
                let _ = stdout.write_all(b",");
            }
            let v = lookup(cfg, key).unwrap_or(Cow::Borrowed(""));
            let _ = write!(
                stdout,
                "\"{}\":\"{}\"",
                format::json_escape(key),
                format::json_escape(&v)
            );
        }
        let _ = stdout.write_all(b"}\n");
        return exit::OK;
    }
    for key in CONFIG_KEYS {
        let v = lookup(cfg, key).unwrap_or(Cow::Borrowed(""));
        let _ = writeln!(stdout, "{key} = {v}");
    }
    exit::OK
}

fn show_one(cfg: &Config, key: &str, json: bool) -> u8 {
    let Some(v) = lookup(cfg, key) else {
        return emit_err(&format!("unknown config key: {key}"), exit::CONFIG_ERROR);
    };
    let mut stdout = std::io::stdout().lock();
    if json {
        let _ = writeln!(
            stdout,
            "{{\"{}\":\"{}\"}}",
            format::json_escape(key),
            format::json_escape(&v)
        );
    } else {
        let _ = writeln!(stdout, "{v}");
    }
    exit::OK
}

/// The key that `kit config` maps onto the repository's `chunker` file,
/// which has the same name, rather than onto `.kit/config`: the object
/// store reads the file itself, so every writer, whichever command runs
/// it, cuts with one chunker.
const CHUNKER_KEY: &str = kit_core::store::CHUNKER_FILE;

fn json_format(opts: &ConfigOpts) -> bool {
    matches!(opts.format, ConfigFormat::Json)
}

fn show_chunker(layout: &RepoLayout, json: bool) -> u8 {
    let store = match ObjectStore::open(layout) {
        Ok(store) => store,
        Err(e) => return emit_err(&format!("chunker: {e}"), exit::CONFIG_ERROR),
    };
    let name = store.chunker().name();
    let mut stdout = std::io::stdout().lock();
    if json {
        let _ = writeln!(stdout, "{{\"{CHUNKER_KEY}\":\"{name}\"}}");
    } else {
        let _ = writeln!(stdout, "{name}");
    }
    exit::OK
}

fn set_chunker(layout: &RepoLayout, value: &str) -> u8 {
    let Some(chunker) = Chunker::from_name(value) else {
        return emit_err(
            &format!(
                "invalid value `{value}` for `chunker` (expected one of: fastcdc-v1, fastcdc-v2)"
            ),
            exit::CONFIG_ERROR,
        );
    };
    let mut store = match ObjectStore::open(layout) {
        Ok(store) => store,
        Err(e) => return emit_err(&format!("chunker: {e}"), exit::CONFIG_ERROR),
    };
    match store.set_chunker(layout, chunker) {
        Ok(()) => exit::OK,
        Err(e) => emit_err(&format!("write chunker: {e}"), exit::CANTCREAT),
    }
}

use super::error as emit_err;
