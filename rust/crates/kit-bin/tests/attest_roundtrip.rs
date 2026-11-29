//! End-to-end tests for `kit attest` + `kit verify-attest`.
//!
//! For each supported algorithm we:
//! 1. Generate a raw 32-byte secret, write it to `.kit/keys/<algo>.key`.
//! 2. Init a fresh repo, stage a file, commit.
//! 3. Shell out to `kit attest --algorithm <X> --signer repo-key`.
//! 4. Build a trust-roots TOML with the matching pubkey.
//! 5. Shell out to `kit verify-attest` and assert exit 0 + one
//! verified signature in the output.
#![allow(clippy::unwrap_used)] // unwrap is the assertion in test helpers

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn kit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kit")
}

/// Build `kit-sign-file`, the reference external signer, and return the
/// path of the binary in the workspace target directory.
fn kit_sign_file_bin() -> std::path::PathBuf {
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root above crates/kit-bin");
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| workspace.join("target"), std::path::PathBuf::from);
    let candidate = target.join("debug").join(if cfg!(windows) {
        "kit-sign-file.exe"
    } else {
        "kit-sign-file"
    });
    let status = Command::new(env!("CARGO"))
        .args(["build", "-p", "kit-sign-file"])
        .arg("--manifest-path")
        .arg(workspace.join("Cargo.toml"))
        // Don't leak the outer harness's flags (e.g. cargo-llvm-cov's
        // `-C instrument-coverage` RUSTFLAGS) into the signer build —
        // it's a fixture binary, not coverage subject matter.
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("LLVM_PROFILE_FILE")
        .status()
        .expect("spawn cargo");
    assert!(status.success(), "cargo build -p kit-sign-file failed");
    candidate
}

fn run_in(cwd: &Path, args: &[&str]) -> Output {
    run_in_with_user_config(cwd, args, None)
}

/// Run `kit` with `XDG_CONFIG_HOME` pointed at a per-call tempdir so
/// the developer's real user config does not leak into the test, and
/// optionally seed a `kit/config` under that tempdir. Mirrors the
/// split: security-sensitive keys live in user-scoped
/// config and per-repo `.kit/config` cannot set them.
fn run_in_with_user_config(cwd: &Path, args: &[&str], user_cfg: Option<&str>) -> Output {
    let xdg_root = tempfile::tempdir().expect("xdg tempdir");
    if let Some(text) = user_cfg {
        let cfg_dir = xdg_root.path().join("kit");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(cfg_dir.join("config"), text).unwrap();
    }
    let out = Command::new(kit_bin())
        .args(args)
        .current_dir(cwd)
        .env("XDG_CONFIG_HOME", xdg_root.path())
        .output()
        .expect("spawn kit");
    // Keep `xdg_root` alive until after the process completes — the
    // child reads the file lazily; if `xdg_root` dropped before this
    // line, the file would be removed mid-run.
    drop(xdg_root);
    out
}

fn init_repo_with_commit(cwd: &Path) {
    assert!(run_in(cwd, &["init"]).status.success());
    // we removed auto-keygen on `kit commit`; tests now create
    // the signing key explicitly.
    let kg = run_in(cwd, &["keygen"]);
    assert!(
        kg.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&kg.stderr)
    );
    fs::write(cwd.join("README.md"), b"hello\n").unwrap();
    assert!(run_in(cwd, &["add", "README.md"]).status.success());
    let c = run_in(cwd, &["commit", "-m", "init"]);
    assert!(
        c.status.success(),
        "commit failed: {}",
        String::from_utf8_lossy(&c.stderr)
    );
}

/// Write a 32-byte raw key file with mode 0600.
fn write_key(path: &Path, bytes: &[u8; 32]) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut dir_perm = fs::metadata(p).unwrap().permissions();
            dir_perm.set_mode(0o700);
            fs::set_permissions(p, dir_perm).unwrap();
        }
    }
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = fs::metadata(path).unwrap().permissions();
        perm.set_mode(0o600);
        fs::set_permissions(path, perm).unwrap();
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn head_commit_hex(cwd: &Path) -> String {
    fs::read_to_string(cwd.join(".kit/refs/heads/main"))
        .expect("read main ref")
        .trim()
        .to_owned()
}

fn head_commit_hash(cwd: &Path) -> kit_core::hash::Hash {
    kit_core::hash::from_hex(&head_commit_hex(cwd)).expect("HEAD commit hash is valid hex")
}

fn commit_file(cwd: &Path, path: &str, body: &[u8], message: &str) {
    fs::write(cwd.join(path), body).unwrap();
    assert!(run_in(cwd, &["add", path]).status.success());
    let out = run_in(cwd, &["commit", "-m", message]);
    assert!(
        out.status.success(),
        "commit failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn repo_key_public_key(cwd: &Path) -> Vec<u8> {
    let secret_bytes = fs::read(cwd.join(".kit/keys/default.key")).unwrap();
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&secret_bytes);
    ed25519_pubkey(&secret)
}

fn write_repo_key_trust_roots(cwd: &Path) {
    let pk = repo_key_public_key(cwd);
    let toml = format!(
        "[[trust_root]]\n\
         keyid = \"{}\"\n\
         kind = \"ed25519\"\n\
         pubkey_hex = \"{}\"\n",
        blake3_keyid(&pk),
        hex_lower(&pk)
    );
    fs::write(cwd.join(".kit/attest-trust-roots.toml"), toml).unwrap();
}

fn save_test_envelope_payload(cwd: &Path, payload: &[u8]) {
    let env = kit_attest::Envelope {
        payload_type: kit_attest::PAYLOAD_TYPE_IN_TOTO.to_owned(),
        payload: payload.to_vec(),
        signatures: vec![kit_attest::Sig {
            keyid: "opaque:test".to_owned(),
            sig: vec![0u8; 64],
        }],
    };
    let bytes = env.encode().expect("test envelope encodes");
    kit_attest::store::save(
        &kit_core::layout::RepoLayout::single(cwd),
        &head_commit_hash(cwd),
        bytes.as_bytes(),
    )
    .expect("save test envelope");
}

// -- Per-algorithm helpers. The CLI will load raw 32-byte key files,
// but the test itself must know the public key to embed in the
// trust-roots TOML.

fn ed25519_pubkey(secret: &[u8; 32]) -> Vec<u8> {
    use ed25519_dalek::SigningKey;
    let sk = SigningKey::from_bytes(secret);
    sk.verifying_key().to_bytes().to_vec()
}

#[test]
fn verify_attest_rejects_envelope_replayed_under_another_commit() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);
    let commit_a = head_commit_hex(root);

    let attest = run_in(
        root,
        &["attest", "--algorithm", "ed25519", "--signer", "repo-key"],
    );
    assert!(
        attest.status.success(),
        "attest failed: stdout={} stderr={}",
        String::from_utf8_lossy(&attest.stdout),
        String::from_utf8_lossy(&attest.stderr)
    );
    write_repo_key_trust_roots(root);

    let verify_a = run_in(
        root,
        &[
            "verify-attest",
            "--commit",
            &commit_a,
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(
        verify_a.status.success(),
        "verify A failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_a.stdout),
        String::from_utf8_lossy(&verify_a.stderr)
    );

    commit_file(root, "README.md", b"hello again\n", "second");
    let commit_b = head_commit_hex(root);

    let src_dir = root.join(".kit/attestations").join(&commit_a);
    let dst_dir = root.join(".kit/attestations").join(&commit_b);
    fs::create_dir_all(&dst_dir).unwrap();
    for entry in fs::read_dir(&src_dir).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), dst_dir.join(entry.file_name())).unwrap();
    }

    let verify_b = run_in(
        root,
        &[
            "verify-attest",
            "--commit",
            &commit_b,
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(!verify_b.status.success(), "replayed attestation verified");
    let stderr = String::from_utf8(verify_b.stderr).unwrap();
    assert!(
        stderr.contains("subject mismatch"),
        "expected subject mismatch, got: {stderr}"
    );
}

#[test]
fn verify_attest_rejects_an_envelope_file_over_the_size_cap() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);
    write_repo_key_trust_roots(root);

    let path = kit_attest::store::envelope_path(
        &kit_core::layout::RepoLayout::single(root),
        &head_commit_hash(root),
        &kit_core::hash::hash(b"oversized"),
    );
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, vec![b' '; kit_attest::store::MAX_ENVELOPE_SIZE + 1]).unwrap();

    let out = run_in(
        root,
        &[
            "verify-attest",
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(!out.status.success(), "oversized envelope verified");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("read error"), "got: {stderr}");
}

#[test]
fn verify_attest_rejects_malformed_statement_payload() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);
    write_repo_key_trust_roots(root);

    save_test_envelope_payload(root, b"not valid json");

    let out = run_in(
        root,
        &[
            "verify-attest",
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(!out.status.success(), "malformed statement verified");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("subject error") || stderr.contains("malformed in-toto"),
        "expected subject error, got: {stderr}"
    );
}

#[test]
fn verify_attest_rejects_statement_subject_errors() {
    let invalid_hex = "g".repeat(64);
    let cases = vec![
        (
            br#"{"_type":"https://in-toto.io/Statement/v1","predicate":{}}"#.to_vec(),
            "Statement has no subject entries",
        ),
        (
            br#"{"subject":[{"name":"commit","digest":{"sha256":"00"}}]}"#.to_vec(),
            "Statement subject has no `blake3` digest",
        ),
        (
            br#"{"subject":[{"name":"commit","digest":{"blake3":"abc"}}]}"#.to_vec(),
            "Statement subject digest is not 64 hex characters",
        ),
        (
            format!(r#"{{"subject":[{{"name":"commit","digest":{{"blake3":"{invalid_hex}"}}}}]}}"#)
                .into_bytes(),
            "Statement subject digest is not valid hex",
        ),
    ];

    for (payload, expected) in cases {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        init_repo_with_commit(root);
        write_repo_key_trust_roots(root);
        save_test_envelope_payload(root, &payload);

        let out = run_in(
            root,
            &[
                "verify-attest",
                "--trust-roots",
                ".kit/attest-trust-roots.toml",
            ],
        );
        assert!(!out.status.success(), "invalid subject payload verified");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("subject error") && stderr.contains(expected),
            "expected subject error containing {expected:?}, got: {stderr}"
        );
    }
}

#[test]
fn attest_and_verify_ed25519_roundtrip() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);

    // For ed25519 repo-key signer, kit uses the existing `.kit/keys/default.key`
    // (already created by `commit`). Read it to derive the pubkey.
    let key_path = root.join(".kit/keys/default.key");
    let secret_bytes = fs::read(&key_path).unwrap();
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&secret_bytes);
    let pk = ed25519_pubkey(&secret);

    let pk_hash = {
        // Per repo-key signer convention, keyid is "blake3:<hex(BLAKE3(pk))>".
        let h = kit_core::hash::hash(&pk);
        kit_core::hash::to_hex(&h)
    };

    let out = run_in(
        root,
        &["attest", "--algorithm", "ed25519", "--signer", "repo-key"],
    );
    assert!(
        out.status.success(),
        "attest failed: status={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    // Trust-roots: keyid is "blake3:<blake3(pk)>", kind = "ed25519", pubkey_hex = hex(pk).
    let toml = format!(
        "[[trust_root]]\n\
         keyid = \"blake3:{}\"\n\
         kind = \"ed25519\"\n\
         pubkey_hex = \"{}\"\n",
        pk_hash,
        hex_lower(&pk)
    );
    let trust_path = root.join(".kit/attest-trust-roots.toml");
    fs::write(&trust_path, toml).unwrap();

    let out = run_in(
        root,
        &[
            "verify-attest",
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(
        out.status.success(),
        "verify-attest failed: status={:?} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("verified") || stderr.contains("Ok"),
        "verify-attest did not report verified signature: {stderr}"
    );
}

#[test]
fn attest_and_verify_secp256k1_roundtrip() {
    use k256::ecdsa::SigningKey;

    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);

    // Fresh secp256k1 secret — avoid zero / small values. Use a
    // deterministic one that's guaranteed valid.
    let mut secret = [0u8; 32];
    secret[31] = 42;
    let pk = {
        let sk = SigningKey::from_bytes((&secret).into()).unwrap();
        sk.verifying_key().to_sec1_point(true).as_bytes().to_vec()
    };
    let keyid = format!("secp256k1:{}", hex_lower(&pk));

    let key_path = root.join(".kit/keys/secp256k1.key");
    write_key(&key_path, &secret);

    // Configure the secp256k1 key path.
    fs::create_dir_all(root.join(".kit")).unwrap();
    fs::write(
        root.join(".kit/config"),
        b"attest.secp256k1_key_path = .kit/keys/secp256k1.key\n",
    )
    .unwrap();

    let out = run_in(
        root,
        &["attest", "--algorithm", "secp256k1", "--signer", "repo-key"],
    );
    assert!(
        out.status.success(),
        "attest failed: status={:?} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let toml = format!(
        "[[trust_root]]\n\
         keyid = \"{}\"\n\
         kind = \"secp256k1\"\n\
         pubkey_hex = \"{}\"\n",
        keyid,
        hex_lower(&pk)
    );
    fs::write(root.join(".kit/attest-trust-roots.toml"), toml).unwrap();

    let out = run_in(
        root,
        &[
            "verify-attest",
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(
        out.status.success(),
        "verify-attest failed: status={:?} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("verified") || stderr.contains("Ok"),
        "verify-attest did not report verified signature: {stderr}"
    );
}

#[test]
fn attest_and_verify_p256_roundtrip() {
    use p256::ecdsa::SigningKey;

    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);

    let mut secret = [0u8; 32];
    secret[31] = 7;
    let pk = {
        let sk = SigningKey::from_bytes(&secret.into()).unwrap();
        sk.verifying_key().to_sec1_point(true).as_bytes().to_vec()
    };
    let keyid = format!("p256:{}", hex_lower(&pk));

    let key_path = root.join(".kit/keys/p256.key");
    write_key(&key_path, &secret);

    fs::create_dir_all(root.join(".kit")).unwrap();
    fs::write(
        root.join(".kit/config"),
        b"attest.p256_key_path = .kit/keys/p256.key\n",
    )
    .unwrap();

    let out = run_in(
        root,
        &["attest", "--algorithm", "p256", "--signer", "repo-key"],
    );
    assert!(
        out.status.success(),
        "attest failed: status={:?} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let toml = format!(
        "[[trust_root]]\n\
         keyid = \"{}\"\n\
         kind = \"p256-sec1\"\n\
         pubkey_hex = \"{}\"\n",
        keyid,
        hex_lower(&pk)
    );
    fs::write(root.join(".kit/attest-trust-roots.toml"), toml).unwrap();

    let out = run_in(
        root,
        &[
            "verify-attest",
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(
        out.status.success(),
        "verify-attest failed: status={:?} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("verified") || stderr.contains("Ok"),
        "verify-attest did not report verified signature: {stderr}"
    );
}

#[test]
fn attest_missing_keyfile_errors_cleanly() {
    // For secp256k1 without a key file, we should get a clear error
    // pointing the user at `kit keygen --algorithm secp256k1`.
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);

    // Force secp256k1 path at a file that doesn't exist.
    fs::write(
        root.join(".kit/config"),
        b"attest.secp256k1_key_path = .kit/keys/does-not-exist.key\n",
    )
    .unwrap();

    let out = run_in(
        root,
        &["attest", "--algorithm", "secp256k1", "--signer", "repo-key"],
    );
    assert!(!out.status.success(), "attest should have failed");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("keygen") || stderr.contains("secp256k1"),
        "error message should mention keygen/secp256k1: {stderr}"
    );
}

#[test]
fn attest_unknown_algorithm_errors() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);

    let out = run_in(root, &["attest", "--algorithm", "rsa"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("rsa") || stderr.contains("algorithm"),
        "error did not explain unknown algorithm: {stderr}"
    );
}

#[test]
fn attest_malformed_predicate_file_errors() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);

    let bad = root.join("bad-predicate.json");
    fs::write(&bad, b"not valid json").unwrap();

    let out = run_in(
        root,
        &[
            "attest",
            "--algorithm",
            "ed25519",
            "--predicate-file",
            bad.to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("predicate") || stderr.contains("JSON") || stderr.contains("json"),
        "error did not mention predicate: {stderr}"
    );
}

// -- External-signer argv pass-through ---------------------------------
//
// The following three tests cover argv pass-through:
// previously, `kit attest --signer external` spawned the signer with
// zero argv and forced wrapper shell scripts. Each test drives the real
// `kit-sign-file` reference binary, which takes `--key <path>` on
// argv — without the pass-through there's no way for the attest to
// reach the key file short of setting `KIT_SIGN_FILE_KEY` in env.

/// Write a 32-byte ed25519 secret to `path` with mode 0600. Returns
/// the matching 32-byte pubkey bytes.
fn write_ed25519_key(path: &Path, secret: &[u8; 32]) -> Vec<u8> {
    write_key(path, secret);
    ed25519_pubkey(secret)
}

/// Shared skeleton for all three pass-through tests: init a repo with a
/// commit, write a 32-byte ed25519 key outside .kit/ (so the CLI has to
/// reach it via argv), and return `(root, key_path, pubkey)`.
fn fixture_for_external_ed25519() -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().to_path_buf();
    init_repo_with_commit(&root);
    let key_path = root.join("external-signer.key");
    let mut secret = [0u8; 32];
    secret[31] = 9;
    let pk = write_ed25519_key(&key_path, &secret);
    (td, key_path, pk)
}

/// Turn a 32-byte ed25519 pubkey into the `blake3:<hex>` keyid kit-sign-file
/// emits for that key.
fn blake3_keyid(pk: &[u8]) -> String {
    let h = kit_core::hash::hash(pk);
    format!("blake3:{}", kit_core::hash::to_hex(&h))
}

#[test]
fn attest_external_cli_flag_passes_argv() {
    // `--external-signer-arg --key --external-signer-arg <path>` must
    // reach `kit-sign-file`'s `Args::parse`. Without pass-through the
    // binary errors with "no key path".
    //
    // `attest.external_signer_path` is user-scoped, NOT
    // per-repo, so we point XDG_CONFIG_HOME at a tempdir and write
    // the config there.
    let (td, key_path, pk) = fixture_for_external_ed25519();
    let root = td.path();
    let signer_bin = kit_sign_file_bin();

    let user_cfg = format!(
        "attest.external_signer_path = {}\n",
        signer_bin.to_str().unwrap()
    );
    let out = run_in_with_user_config(
        root,
        &[
            "attest",
            "--algorithm",
            "ed25519",
            "--signer",
            "external",
            "--external-signer-arg",
            "--key",
            "--external-signer-arg",
            key_path.to_str().unwrap(),
        ],
        Some(&user_cfg),
    );
    assert!(
        out.status.success(),
        "attest failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Prove the attestation verifies against the key we wrote.
    let toml = format!(
        "[[trust_root]]\n\
         keyid = \"{}\"\n\
         kind = \"ed25519\"\n\
         pubkey_hex = \"{}\"\n",
        blake3_keyid(&pk),
        hex_lower(&pk)
    );
    fs::write(root.join(".kit/attest-trust-roots.toml"), toml).unwrap();
    let out = run_in(
        root,
        &[
            "verify-attest",
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(
        out.status.success(),
        "verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn attest_external_config_args_pass_through() {
    // Same workflow via `attest.external_signer_args` in user-scoped
    // config. The per-repo path was an attack vector and is rejected
    // with a warning; this test verifies the legitimate user-scoped
    // configuration still works end-to-end.
    let (td, key_path, pk) = fixture_for_external_ed25519();
    let root = td.path();
    let signer_bin = kit_sign_file_bin();

    let user_cfg = format!(
        "attest.external_signer_path = {}\n\
         attest.external_signer_args = --key|{}\n",
        signer_bin.to_str().unwrap(),
        key_path.to_str().unwrap()
    );

    let out = run_in_with_user_config(
        root,
        &["attest", "--algorithm", "ed25519", "--signer", "external"],
        Some(&user_cfg),
    );
    assert!(
        out.status.success(),
        "attest failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let toml = format!(
        "[[trust_root]]\n\
         keyid = \"{}\"\n\
         kind = \"ed25519\"\n\
         pubkey_hex = \"{}\"\n",
        blake3_keyid(&pk),
        hex_lower(&pk)
    );
    fs::write(root.join(".kit/attest-trust-roots.toml"), toml).unwrap();
    let out = run_in(
        root,
        &[
            "verify-attest",
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(out.status.success());
}

#[test]
fn attest_additional_signer_args_clause_pass_through() {
    // Multi-sig: primary is repo-key ed25519 (auto-generated), additional
    // signer is external ed25519 via kit-sign-file + `args=` clause.
    // Both signatures must land in the envelope and verify.
    let (td, key_path, pk_ext) = fixture_for_external_ed25519();
    let root = td.path();
    let signer_bin = kit_sign_file_bin();

    // Primary (repo-key) ed25519 is whatever `.kit/keys/default.key`
    // the commit step created. Read it to derive its pubkey.
    let primary_secret = fs::read(root.join(".kit/keys/default.key")).unwrap();
    let mut primary = [0u8; 32];
    primary.copy_from_slice(&primary_secret);
    let pk_primary = ed25519_pubkey(&primary);

    // No need for a config — the additional-signer spec carries its
    // own path=.
    let spec = format!(
        "algorithm=ed25519,signer=external,path={},args=--key|{}",
        signer_bin.to_str().unwrap(),
        key_path.to_str().unwrap()
    );
    let out = run_in(
        root,
        &[
            "attest",
            "--algorithm",
            "ed25519",
            "--signer",
            "repo-key",
            "--additional-signer",
            &spec,
        ],
    );
    assert!(
        out.status.success(),
        "attest failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("2 signature(s)"),
        "expected envelope to carry two signatures; got: {stderr}"
    );

    // Trust roots must list BOTH keys so verify-attest accepts both.
    let toml = format!(
        "[[trust_root]]\n\
         keyid = \"{}\"\n\
         kind = \"ed25519\"\n\
         pubkey_hex = \"{}\"\n\
         \n\
         [[trust_root]]\n\
         keyid = \"{}\"\n\
         kind = \"ed25519\"\n\
         pubkey_hex = \"{}\"\n",
        blake3_keyid(&pk_primary),
        hex_lower(&pk_primary),
        blake3_keyid(&pk_ext),
        hex_lower(&pk_ext),
    );
    fs::write(root.join(".kit/attest-trust-roots.toml"), toml).unwrap();
    let out = run_in(
        root,
        &[
            "verify-attest",
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
        ],
    );
    assert!(
        out.status.success(),
        "verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn trusted_match_survives_untrusted_envelope_and_predicate_filter_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);
    assert!(run_in(root, &["attest"]).status.success());
    let layout = kit_core::layout::RepoLayout::single(root);
    let commit = kit_core::refs::resolve_head(&layout).unwrap().unwrap();
    let paths = kit_attest::store::list(&layout, &commit).unwrap();
    let original = fs::read(&paths[0]).unwrap();
    let env = kit_attest::envelope::decode(&original).unwrap();
    let key = kit_core::sign::load_key(&root.join(".kit/keys/default.key")).unwrap();
    let trust = root.join("trust.toml");
    fs::write(
        &trust,
        format!(
            "[[trust_root]]\nkeyid = \"{}\"\nkind = \"ed25519\"\npubkey_hex = \"{}\"\n",
            env.signatures[0].keyid,
            kit_core::hash::to_hex_bytes(&key.public.0)
        ),
    )
    .unwrap();
    let mut bad = env.clone();
    bad.signatures[0].sig = vec![0; 64];
    let bad_bytes = kit_attest::envelope::encode(&bad).unwrap();
    kit_attest::store::save(&layout, &commit, bad_bytes.as_bytes()).unwrap();
    let args = ["verify-attest", "--trust-roots", trust.to_str().unwrap()];
    assert!(run_in(root, &args).status.success());
    let mut filtered = args.to_vec();
    filtered.extend(["--predicate-type", "https://absent.example/v1"]);
    assert!(!run_in(root, &filtered).status.success());
    filtered[4] = libkit::attestation::DEFAULT_PREDICATE_TYPE;
    assert!(run_in(root, &filtered).status.success());
}

/// An attestation about a commit beyond the shallow boundary is checked
/// and reported as beyond the boundary, never as a verified commit
/// (SPEC-SHALLOW §6, SH9).
#[test]
fn verify_attest_reports_a_commit_beyond_the_shallow_boundary() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    init_repo_with_commit(root);
    let old = head_commit_hex(root);
    let attest = run_in(
        root,
        &["attest", "--algorithm", "ed25519", "--signer", "repo-key"],
    );
    assert!(
        attest.status.success(),
        "{}",
        String::from_utf8_lossy(&attest.stderr)
    );
    commit_file(root, "README.md", b"hello again\n", "second");
    let new = head_commit_hex(root);
    // An attested commit is a gc root, so the envelope steps aside while gc
    // drops the history beyond the new boundary, and comes back after, as
    // an attestation fetched for a commit beyond the boundary would.
    let held = root.join(".kit/attestations").join(&old);
    let aside = td.path().join("aside");
    fs::rename(&held, &aside).unwrap();
    fs::write(root.join(".kit/shallow"), format!("{new}\n")).unwrap();
    assert!(run_in(root, &["gc", "--grace-secs", "0"]).status.success());
    assert!(!run_in(root, &["cat-file", "-t", &old]).status.success());
    fs::rename(&aside, &held).unwrap();
    write_repo_key_trust_roots(root);

    let out = run_in(
        root,
        &[
            "verify-attest",
            "--commit",
            &old,
            "--trust-roots",
            ".kit/attest-trust-roots.toml",
            "--format",
            "json",
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stderr.contains("beyond the shallow boundary"), "{stderr}");
    assert!(
        !stderr.contains("ok: at least one attestation verified"),
        "the commit must not read as verified: {stderr}"
    );
    assert!(
        stdout.contains("\"beyond_shallow_boundary\":true"),
        "{stdout}"
    );
}
