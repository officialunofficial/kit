# Fuzzing

kit ships **bounded property tests** that exercise the
binary parsers from adversarial inputs. They live in the `kit-fuzz`
crate at `rust/fuzz/` and run in two modes:

- `cd rust && cargo test --manifest-path fuzz/Cargo.toml` &mdash; plain unit-test
  harness over the target bodies; stable Rust, no extra tooling. CI runs
  this.
- `cd rust/fuzz && cargo +nightly fuzz run --features libfuzzer <target>` &mdash; libfuzzer-sys
  harness for coverage-guided runs. Same target bodies, same
  guardrails.

The property-test approach is deliberate: an earlier attempt that ran
inputs through a page-backed allocator ballooned to hundreds of GiB on a
pathological corpus. Everything in this document exists to prevent that
from recurring.

## What is fuzzed

| Target file                    | Target function             |
| ------------------------------ | --------------------------- |
| `fuzz_targets/delta.rs`        | `delta::decode`             |
| `fuzz_targets/pack.rs`         | `pack::PackReader::read`    |
| `fuzz_targets/tree.rs`         | `serialize::deserialize`    |
| `fuzz_targets/software_key_record.rs` | `EncryptedKeyRecord::decode` |
| `fuzz_targets/git_commit_parse.rs` | `kit-git-bridge gitparse::parse_commit` (untrusted upstream bytes, SPEC-GIT-IMPORT §2) |
| `fuzz_targets/git_tag_parse.rs` | `kit-git-bridge gitparse::parse_tag` |
| `fuzz_targets/git_tree_parse.rs` | `kit-git-bridge gitparse::parse_tree` plus `map_mode` |
| `fuzz_targets/rpc_decode.rs`   | `SignerFrame` / `SshFrame` wire decode (never panics) plus `Arbitrary`-driven encode/decode roundtrip |
| `fuzz_targets/ssh_session.rs`  | `kit_serve::serve_session` (arbitrary client bytes after a valid `Hello`; the session ends, every pack on disk hashes to its name, no temp file stays, nothing is written outside `packs/` and `refs/`) |
| `fuzz_targets/sparse_verify.rs` | `sparse::build_sparse` / `sparse::verify_sparse` (never panics on adversarial manifest/proof bytes) |
| `fuzz_targets/merkle_proof.rs` | `merkle::compute_{tree,chunked}_id` / `merkle::Proof::decode` / `merkle::verify_tree_entry` / `merkle::verify_chunk` (never panics; a freshly built proof verifies; adversarial proof bytes reject cleanly, whether at decode or at verify) |
| `fuzz_targets/merkle_packlist.rs` | `transfer::decode_packlist` / `transfer::encode_packlist` (never panics; a decoded node re-encodes and re-decodes to the same node) |
| `fuzz_targets/disclosure_decode.rs` | `verify::verify_disclosure` decode path (SPEC-DISCLOSURE) — never panics on adversarial bundle bytes, regardless of the commit id checked against; every `Vec`/`Proof` length is bounded before allocation |
| `fuzz_targets/verify_disclosure.rs` | `verify::verify_disclosure` / `verify::build_disclosure` (never panics; a freshly built bundle over a real `ObjectStore` fixture verifies; a mutated bundle rejects cleanly) |
| `fuzz_targets/span_decode.rs` | `verify::span::verify_disclosure_span` structural decode (never panics on arbitrary KDSP bytes; lengths and counts are checked before allocation) |
| `fuzz_targets/verify_span.rs` | `verify::span::{encode_span,verify_disclosure_span}` (a newly encoded committed span verifies; its mutated commit id rejects; arbitrary input never panics) |
| `fuzz_targets/ed25519_batch.rs` | `sign::verify_ed25519_batch` / `sign::verify_ed25519` (raw, honest and bit-flipped entries; the batch accepts exactly when every entry passes the single check) |
| `fuzz_targets/pack_entries.rs` | `pack::PackEntries` (never panics on adversarial pack bytes; a pack `PackReader::read` accepts also parses as `PackEntries` with the same entry count) |
| `fuzz_targets/verify_closure.rs` | `verify::verify_closure` / `verify::verify_closure_packs` / `verify::verify_closure_manifest` / `verify::export_closure` (never panics; a freshly exported snapshot closure verifies; a mutated manifest rejects cleanly; raw adversarial bytes fed directly as pack buffers — whole and split into two — to `verify_closure_packs`/`verify_closure_manifest` never panic and any `Ok` report is internally consistent; raw bytes that decode as a manifest, version 1 or 2, re-encode to the same bytes; a version 2 manifest with a flipped byte never decodes) |
| `fuzz_targets/envelope_decode.rs` | `kit_attest::envelope::decode` (every accepted input re-encodes to exactly itself) |
| `fuzz_targets/name_rules.rs` | `TreeEntry::validate_name`, `index::validate_index_path`, `refs::validate_ref_name`, `refs::validate_ref_name_grammar`, `refs::check_new_ref_name` (never panic; a name that breaks a stated rule is refused; an index path holds only valid entry names; a new ref name is accepted exactly when `validate_ref_name` accepts it) |
| `fuzz_targets/fetch_cursor_record.rs` | `kit_sync::cursor::parse` (an accepted record survives a write and a parse) |
| `fuzz_targets/ref_wire_decode.rs` | `refs::decode_ref_wire` / `refs::parse_lowercase_hash` (an accepted hash survives an encode and decode round trip), the `PREVIOUS_HEAD` and `HEAD_HISTORY` parsers (an accepted record holds at most 16 entries and its complete lines re-encode to the input, less a torn tail with no newline) |
| `fuzz_targets/index_decode.rs` | `index::deserialize` (an accepted index survives a serialize and deserialize round trip) |
| `fuzz_targets/history_order_decode.rs` | `TimestampDiscovery::decode` (every accepted input re-encodes to exactly itself) |
| `fuzz_targets/conflict_state_decode.rs` | `ops::conflict_state::deserialize_conflicts` (an accepted list survives a serialize and deserialize round trip) |
| `fuzz_targets/sparse_wire_decode.rs` | `sparse::decode_sparse_response` / `sparse::decode_sparse_cache` (never panics on any input) |
| `fuzz_targets/git_object_parse.rs` | `gitobj::GitObject::parse_raw`, the `kit-git-bridge` header, timestamp and person parsers, and the bridge commit reconstruction with its `kit-chunker` header (an accepted raw object re-renders to exactly the input) |
| `fuzz_targets/repo_identity_parse.rs` | The `repo_identity` namespace, repository and remote identity `parse` functions (an accepted value re-parses from its text form to the same text) |
| `fuzz_targets/commitment_parse.rs` | `write_auth::ContentCommitment::parse` (an accepted commitment displays as exactly the input text) |
| `fuzz_targets/ignore_parse.rs` | `ignore::parse` / `ignore::parse_checked` / `ops::restore::parse_sparse_patterns` (never panics on any text; the checked parse agrees with the plain parse and refuses only past the pattern count or length limit) |
| `fuzz_targets/grant_parse.rs` | `Grant::parse` / `SignedHeader::parse` (an accepted input re-encodes to exactly itself) |
| `fuzz_targets/epoch_visibility_parse.rs` | `EpochStatement::parse` / `VisibilityStatement::parse` / `UrlTokenStatement::parse` / `TokenTarget::parse`, the URL token verifier, the stateless grant verifiers and the `webauthn-p256` blob and client data parsers |
| `fuzz_targets/config_parse.rs` | `libkit::config::apply_text` (a repository config never sets a user-scoped key, aliases included) and `libkit::config::split_alias` (an accepted value's arguments, each quoted, split back to the same arguments) |
| `fuzz_targets/stash_list.rs` | `ops::stash::deserialize_list` (an accepted list re-encodes to exactly itself) |
| `fuzz_targets/bridge_map.rs` | The `kit-git-bridge` map and ref-state loaders (never panic on any file content) |
| `fuzz_targets/pack_cursor_decode.rs` | `pack::window::WindowCursor::from_bytes` (an accepted cursor re-encodes to exactly itself) |
| `fuzz_targets/chunked_blob_build.rs` | `worktree::chunked_blob_from_bytes` (the manifest records the input length); `worktree::chunked_blob_from_bytes_with` and `Chunker::FastCdcV2` (the v2 manifest names its chunker, decodes back to itself, and its cuts cover the input); `chunker` cut bounds, coverage, and parallel and streaming cuts matching the sequential iterator; `Chunker::from_line`, the repository `chunker` file parser (an accepted line is exactly a name and a newline) |
| `fuzz_targets/trust_roots_parse.rs` | `trust_roots::parse` / `kit_core::hash::from_hex_bytes` (an accepted file serializes to text that parses back to the same entries; every accepted key has a length that fits its kind) |
| `fuzz_targets/ssh_url_parse.rs` | `kit_transport_ssh::parse_kit_ssh_url` / `validate_ssh_path` (an accepted target has a user, a host and a valid path, and no control byte) |
| `fuzz_targets/ssh_cursor_reply.rs` | `kit_transport_ssh::cursor_from_reply` (an accepted cursor is 1 to 64 bytes and comes from a reply with no unknown field) |
| `fuzz_targets/s3_cursor_listing.rs` | `kit_transport_s3::parse_cursor_page` (an accepted page holds at most one entry per `<Contents>` element, each with a key, an `ETag` and a `LastModified` time) |
| `fuzz_targets/grant_fields_parse.rs` | The `kit_attest::grant::text` field parsers, `Capabilities::parse`, `RefFlags::parse`, `RefPattern::parse`, `RefScopes::parse`, `AcceptedSchemes::from_tokens`, `is_loopback_origin` and `Grant::parse_with_id` (an accepted value re-encodes to exactly the input; an accepted grant id is the hash of the input) |
| `fuzz_targets/store_read_blob.rs` | `store::ObjectStore::read_object` on `Blob`-tagged bytes (returns exactly what `serialize::deserialize` returns; a valid blob reads back whole) |
| `fuzz_targets/read_to_end_capped.rs` | `store::read_to_end_capped` (a stream is read whole exactly when it fits the limit, otherwise `ObjectTooLarge`) |
| `fuzz_targets/self_update_extract.rs` | `self_update::extract_binary_within` (never panics; a well-formed archive extracts whole; a cap below one tar header gives `UnpackedTooLarge`; an entry cap gives `TooManyEntries`) |
| `fuzz_targets/self_update_version.rs` | `self_update::cmp_versions` / `self_update::validate_tag` (never panic; the version order is reflexive, antisymmetric and transitive; a tag is valid exactly when it starts with `v` and the rest parses) |
| `fuzz_targets/revspec_parse.rs` | `libkit::revspec::resolve_revision` (never panics on any text; a resolved hash names a stored object; `HEAD`, `main~2` and `v1^0` keep their answers) |
| `fuzz_targets/log_parse.rs` | `libkit::log::date::parse` and `libkit::log::history` (a date parses the same twice, and `@<n>` reads as `n`; a walked history has no repeated commit, names only stored commits and never shows a parent before a child) |
| `fuzz_targets/diff_args.rs` | `libkit::diff::compute` (never panics on any revisions or paths with any flags; the patch body and the change counts of every entry never panic; `HEAD~1 HEAD` keeps its answer) |
| `fuzz_targets/rename_score.rs` | `kit_core::ops::parse_rename_score` and `detect_renames` (a threshold parses the same twice and stays at most `MAX_SCORE`, and `<n>%` reads as `n`; one deleted and one added blob make at most one pair, at most 100%, identical content at 100%, the same score with the sides swapped and with the blob in two chunks; none panics) |
| `fuzz_targets/blame_line_range.rs` | `libkit::blame::line_range::parse` and `libkit::blame::blame` (a range parses the same twice and sits inside the file; a blame never panics on any range, revision or revision to skip, with or without the reverse walk; `-L 2` on `a.txt` keeps its answer) |
| `fuzz_targets/branch_glob.rs` | `libkit::branch::glob_match` (never panics on any pattern or name; a match gives the same answer twice; `*` matches every name; a name with no metacharacter matches itself) |
| `fuzz_targets/push_refspec.rs` | `libkit::push::parse_refspec` (never panics on any text; a refspec gives the same answer twice; an accepted refspec has two pushable branch names, no wildcard and no leading `+`, and its names joined by `:` parse back to it) |
| `fuzz_targets/index_path_arg.rs` | `libkit::pathspec::index_path_for_arg` (never panics on a relative argument; an argument gives the same answer twice; an answer is a valid index path with no empty, `.` or `..` component; a plain name gives itself) |
| `fuzz_targets/identity_parse.rs` | `libkit::identity::parse_author` and `libkit::identity::decode_config` (never panic on any text; a text gives the same answer twice; a key that parses has 32 bytes; a DID key that parses is valid; the full form of a key or a DID key parses back to itself) |
| `fuzz_targets/rebase_todo_parse.rs` | `libkit::rebase::parse_todo` (never panics on any text; a todo list reads the same twice; a result has one commit for each step but `exec` and one command for each `exec` and one valid branch for each `update-ref`, names only listed commits, never folds its first commit and holds only one-line commands; a full hash names its commit) |
| `fuzz_targets/shallow_record.rs` | `kit_core::shallow::parse` (never panics on any bytes; an accepted record is not empty and encodes back to its input, so only the canonical form is accepted) |
| `fuzz_targets/rebase_autosquash.rs` | `kit_core::ops::rebase::autosquash` (never panics on any subjects; arranges every commit once, starts with a pick, keeps the picks in order, makes every plain subject a pick, and gives the same order when it arranges its own result) |
| `fuzz_targets/patch_parse.rs` | `kit_core::ops::patch::parse` (never panics on any text; a parsed patch names a file, every path is a valid index path, every hunk keeps its counts, reversing twice gives the patch back, and a one-hunk file patch turns its old side into its new side) |
| `fuzz_targets/mailbox_parse.rs` | `kit_core::ops::mailbox::split` and `parse` (never panic on any text; the mails are slices of the text, and a mail that parses has an author and a patch that parses) |
| `fuzz_targets/rerere_entry.rs` | `kit_core::ops::rerere::entry_is_valid` (never panics on any name and sides; a valid entry is named by the id of its sorted sides, and the sides of any conflict make a valid entry under their id) |
| `fuzz_targets/signer_spec_parse.rs` | `libkit::attestation::SignerSpec` (never panics on any text; a spec parses the same twice; an accepted spec names an algorithm and a signer; a refusal names the flag) |
| `fuzz_targets/secret_hex_parse.rs` | `libkit::keys::parse_secret_hex` (never panics on any text; exactly 64 hex digits in either case are accepted; the secret equals the digits; a refusal never shows the text) |
| `fuzz_targets/git_patch_text.rs` | `libkit::git::patch::slug`, `split_range`, `is_mbox_from_line` and `rfc2822` (a subject gives a name of at most 52 letters, digits and dashes, and the same name twice; a range always has an end; a date always ends with `+0000`; none panics) |
| `fuzz_targets/git_url_shape.rs` | `libkit::git::validate_url` and `libkit::git::export::is_remote_location` (a location is refused if and only if it is empty or starts with `-`; a location with a scheme is remote; none panics) |
| `fuzz_targets/git_claim.rs` | `libkit::git::verify::claim_accepts` (never panics on any payload; a statement that holds exactly the binding is accepted; the same statement is refused for another source) |
| `fuzz_targets/remote_validate.rs` | `libkit::remote::validate_url` and `libkit::remote::validate_name` (never panic on any text; an answer is the same twice; an address that passes names a `kit+` or `git+` scheme and has no control character; a name that passes has no dot, no control character and is not `default`) |
| `fuzz_targets/grants_spec.rs` | `libkit::grants::spec::parse_ttl`, `canonical_capabilities`, `canonical_audiences`, `canonical_ref_scopes` and `libkit::grants::parse_relying_parties` (never panic on any text; an answer is the same twice; a lifetime that parses is positive and at most 30 days; a capability set reads back from its token; canonical audiences and ref scopes stay the same when canonicalized again; a relying-party list has no id twice) |
| `fuzz_targets/transfer_url.rs` | `libkit::transfer::scheme` (never panics on any text; an answer is the same twice; an accepted URL has the prefix of the scheme that it names; a refusal of a URL with `@`, `?` or `#` shows none of those characters) |
| `fuzz_targets/absolute_config_home.rs` | `libkit::config::xdg_config_home` (a result is always absolute; a set `XDG_CONFIG_HOME` is never repaired; an absolute `HOME` gives `HOME/.config`) |
| `fuzz_targets/attestation_pack.rs` | Decode fetch and push records and read a pack with a bounded decode budget. |
| `fuzz_targets/local_pack_index.rs` | Read a local pack index without panicking on malformed bytes. |
| `fuzz_targets/maintenance_stamp.rs` | Each accepted maintenance stamp encodes back to the same bytes. |

Targets that exercise crate-private parser surfaces should expose a minimal
`#[cfg(feature = "fuzzing")]` wrapper from that crate and enable the feature in
`rust/fuzz/Cargo.toml`, as `software_key_record` does for `kit-keystore`. The `read_to_end_capped`,
`self_update_extract` and `self_update_version` targets use the same `fuzzing`
feature on `kit-core` and `kit-bin`. The `absolute_config_home` target needs no
feature, because `libkit::config::xdg_config_home` is public.

## Parser coverage

Every public function that decodes or parses bytes or text appears below.
Each one has a fuzz target, or a written reason why it has none.

| Parser | Fuzz target or reason |
| ------ | --------------------- |
| `kit_sync::attestation_records::Record::decode`, `kit_attest::pack::read` | `attestation_pack` |
| `kit_core::store::fuzz_local_pack_index` | `local_pack_index` |
| `kit_core::ops::gc::fuzz_maintenance_stamp` | `maintenance_stamp` |
| `kit_attest::envelope::decode` | `envelope_decode` |
| `kit_attest::grant` `Grant::parse`, `SignedHeader::parse`, `RepoScope` and `RefScope` `parse`, capability and visibility field `parse` | `grant_parse` |
| `kit_attest::grant::text` `split_fields`, `decimal_u64`, `decimal_millis`, `hex32`, `audiences`; `Grant::parse_with_id`; `Capabilities::parse`; `RefFlags::parse`, `RefPattern::parse`, `RefScopes::parse`; `AcceptedSchemes::from_tokens`; `is_loopback_origin` | `grant_fields_parse` |
| `kit_attest::grant` `EpochStatement::parse`, `VisibilityStatement::parse`, `UrlTokenStatement::parse`, `TokenTarget::parse`, `verify_url_token` | `epoch_visibility_parse` |
| `kit_attest::grant::webauthn` `WebAuthnAssertion::parse` | `epoch_visibility_parse` |
| `kit_attest::webauthn::decode_pae_b64_standard` | None. It is one call to the audited base64 decoder, and it has no parsing code of its own. |
| `kit_core::serialize::deserialize` | `tree` |
| `kit_core::delta::decode` | `delta` |
| `kit_core::pack` `PackReader::read`, `PackEntries` | `pack`, `pack_entries` |
| `kit_core::pack::window::WindowCursor::from_bytes` | `pack_cursor_decode` |
| `kit_core::merkle::Proof::decode` | `merkle_proof` |
| `kit_core::transfer::decode_packlist` | `merkle_packlist` |
| `kit_core::sparse::decode_sparse_response`, `decode_sparse_cache` | `sparse_wire_decode` |
| `kit_core::verify` closure manifest `decode` | `verify_closure` |
| `kit_core::refs::decode_ref_wire`, `parse_lowercase_hash`, the `PREVIOUS_HEAD` and `HEAD_HISTORY` parsers | `ref_wire_decode` |
| `kit_sync::cursor::parse` | `fetch_cursor_record` |
| `kit_core::index::deserialize` | `index_decode` |
| `kit_core::history_order` `TimestampDiscovery::decode` | `history_order_decode` |
| `kit_core::ops::conflict_state::deserialize_conflicts` | `conflict_state_decode` |
| `kit_core::ops::stash::deserialize_list` | `stash_list` |
| `kit_core::repo_identity` every `parse` and `parse_bare_allowed` | `repo_identity_parse` |
| `kit_core::write_auth::ContentCommitment::parse` | `commitment_parse` |
| `kit_core::ignore::parse`, `parse_checked`, `ops::restore::parse_sparse_patterns` | `ignore_parse` |
| `kit_core::object::TreeEntry::validate_name`, `kit_core::index::validate_index_path`, `kit_core::refs::validate_ref_name`, `validate_ref_name_grammar`, `check_new_ref_name` | `name_rules` |
| `kit_core::worktree::chunked_blob_from_bytes`, `chunked_blob_from_bytes_with`, `chunker::Chunker::from_line` | `chunked_blob_build` |
| `kit_git_bridge::gitparse` `parse_commit`, `parse_tag`, `parse_tree`, `parse_person` | `git_commit_parse`, `git_tag_parse`, `git_tree_parse`, `git_object_parse` |
| `kit_git_bridge::gitobj::GitObject::parse_raw`, `author::parse_timestamp`, `headers` `parse_identity`, `parse_hash`, `parse_signature`, `reconstruct` `chunker_of_commit`, `reconstruct_commit` | `git_object_parse` |
| `kit_keystore` encrypted key record `decode` | `software_key_record` |
| `libkit::config` text parsing (`apply_text`), `split_alias` | `config_parse` |
| `libkit::config::parse_pipe_list` | None. It splits a user-written config value on `\|`. It does no other parsing. Unit tests cover it. |
| `kit_bin::grants::parse_relying_parties`, `grants::spec::parse_ttl`, `grants::cli::parse_timeout`, `grants::cli::parse_namespace` | None. They read command-line text that the user types, not bytes from a peer or a repository. Unit tests cover them. |
| `libkit::attest_signer::parse_algorithm`, `libkit::attest_signer::Kind::from_str` | None. They match a command-line word against a fixed list. Unit tests cover them. |
| `kit_bin::commands::trust_roots::parse`, `kit_core::hash::from_hex_bytes` | `trust_roots_parse` |
| `kit_core::store::read_to_end_capped` (private) | `read_to_end_capped` |
| `kit_core::store::ObjectStore::read_object`, the `Blob` head check | `store_read_blob` |
| `kit_bin::commands::self_update` `extract_binary_within` (private) | `self_update_extract` |
| `kit_bin::commands::self_update` `parse_version`, `cmp_versions`, `validate_tag` | `self_update_version` |
| `libkit::config::xdg_config_home` | `absolute_config_home` |
| `libkit::revspec::resolve_revision` | `revspec_parse` |
| `libkit::log::date::parse`, the selection text of `libkit::log::history` | `log_parse` |
| The revision and path arguments of `libkit::diff::compute` | `diff_args` |
| `kit_core::ops::parse_rename_score`, the span signature of `kit_core::ops::detect_renames` | `rename_score` |
| `libkit::blame::line_range::parse`, the revision range of `libkit::blame::blame` | `blame_line_range` |
| The patterns of `libkit::grep::Matcher` | None. The user types them, the `regex` crate parses them in linear time and refuses an invalid one, and the searched files are read through the existing blob readers. Unit tests and a property test cover the line scanner. |
| `libkit::branch::glob_match` | `branch_glob` |
| `libkit::push::parse_refspec` | `push_refspec` |
| `libkit::pathspec::index_path_for_arg` | `index_path_arg` |
| `libkit::identity::parse_author`, `libkit::identity::decode_config` | `identity_parse` |
| The branch name and the id that `libkit::linked::add` derives from a path | None. It builds a name from a local path, and then `refs::validate_ref_name` or `layout::validate_worktree_id` must accept the name. Unit tests cover the derivation. |
| The path arguments of `libkit::add::stage` | None. A named path is checked against the file system, not parsed. Integration tests cover a path outside the repository and a path through a symlink. |
| `libkit::rebase::parse_todo` | `rebase_todo_parse` |
| `kit_core::shallow::parse`, the shallow boundary record `.kit/shallow` | `shallow_record` |
| The `fixup!` and `squash!` subjects that `kit_core::ops::rebase::autosquash` reads | `rebase_autosquash` |
| The `actions` and `update-refs` files that `kit_core::ops::rebase::read_state` reads | None. kit writes them under `.kit/rebase-apply/` for its own paused rebase, and they never come from a peer. They are size-capped, and unit tests cover malformed text, which reads as invalid state. |
| The `kit log` text that `kit shortlog` reads on standard input | None. It is the user's own input, read line by line for `Author:` and indented subject lines; every line is either taken as text or skipped, so no input is refused or can fail. Unit tests cover the reader. |
| The patch text that `kit apply` and `kit am` read | `patch_parse` |
| The `--prefix` and paths of `kit archive` | None. The prefix is checked for a leading `/` and `..` parts, and each path goes through `pathspec::index_path_for_arg`; `kit archive` writes tar but parses none. Unit and integration tests cover both. |
| The `-L <range>:<file>` argument of `kit log` | None for the split: kit cuts the text at its first `:` and treats the rest as a path, which `pathspec::index_path_for_arg` checks. The range part goes to `libkit::blame::line_range::parse`, which `blame_line_range` fuzzes. |
| The diff text that `kit range-diff` reshapes into a patch | None. kit writes that diff itself, from its own trees, in the same process; the reshaping takes each line as text or skips it, so no input is refused. Integration tests, one against `git range-diff`, cover it. |
| The mailbox that `kit am` reads | `mailbox_parse` |
| The `am/` state files that `kit am` reads: `orig-head`, `next` and `last` | None. kit writes them under `.kit/am/` for its own paused `am`, and they never come from a peer. They are read with a 128-byte cap and checked as 64 hex digits or a number of at most four digits. The mails in `am/` are read again by `mailbox_parse`'s parser. |
| The `rr-cache/` entries that `libkit::rerere` reads: `version`, the entry name, `side1`, `side2` and `postimage` | `rerere_entry` for the name and sides. `version` is compared byte for byte, the files are size-capped, and a `postimage` is copied as it is, never parsed. |
| `libkit::attestation::SignerSpec` | `signer_spec_parse` |
| `libkit::keys::parse_secret_hex` | `secret_hex_parse` |
| `libkit::git::patch::split_range`, `slug`, `is_mbox_from_line`, `rfc2822` | `git_patch_text` |
| `libkit::git::validate_url`, `libkit::git::export::is_remote_location` | `git_url_shape` |
| `libkit::git::verify::claim_accepts` | `git_claim` |
| `libkit::remote::validate_url`, `validate_name` | `remote_validate` |
| The field spellings of `libkit::grants::spec`, `libkit::grants::parse_relying_parties` | `grants_spec` |
| `libkit::transfer::scheme` | `transfer_url` |
| `kit_bin::clap_args::parse`, `term::parse` | None. They wrap the `clap` parser and the terminal setting. They read local arguments only. |
| `kit_transport_ssh::url::parse_kit_ssh_url`, `validate_ssh_path` | `ssh_url_parse` |
| `kit_transport_ssh::cursor_from_reply` | `ssh_cursor_reply` |
| `kit_transport_s3::parse_cursor_page` | `s3_cursor_listing` |
| `kit_transport_s3::sigv4::parse_host` | None. It strips a scheme prefix from a configured endpoint. It does no other parsing. Unit tests cover it. |
| `kit_serve::serve_session` wire handling | `ssh_session`, `rpc_decode` |
| `kit-client` connect stream frame decoder (private) | None. It is not a public function. Unit tests in `connect/tests.rs` cover it. |

One surface has no fuzz target by design. `restore` resolves symlinks. Its
file-system side effects make it too easy to create symlink cycles. Revisit
it once a virtual file system exists to sandbox the target.

## Invariants per target

All targets share the same base invariants:

- No panic.
- No out-of-memory that is not an explicit `Vec::with_capacity`-caught
  allocation failure at the parser boundary.
- Every iteration has a wall-clock budget. Use 100 ms by default.

Target-specific invariants:

- **Packfile**: declared entry count plus declared entry lengths are
  bounds-checked against the actual input length *before* the parser
  allocates the entries vector. The most important regression case is
  "pack header claims count = 9 999 999, body is 0 bytes": the parser
  must reject before pre-allocating any large structure.
- **Tree**: every `TreeEntry.name` accepted by the parser is
  non-empty, contains no path separators and no NUL bytes, is not `.`
  or `..`, and is at most 255 bytes. Every mode is one of the defined
  enumerated values.
- **Delta**: a `COPY` instruction's `offset + length` stays within the
  base slice; a truncated `COPY` header or `INSERT` literal produces
  `DeltaCorrupt`; opcode `0x00` is always rejected.
- **KDSP span**: the decode target accepts arbitrary capped bytes without a
  panic. The verify target re-encodes the committed two-chunk fixture through
  the product encoder, verifies its 20-byte range, rejects a changed embedded
  commit id, then checks arbitrary capped bytes. The fixture and its derived
  bundles are fixed; libfuzzer mutates only the separate adversarial input.

## How to run

```sh
cd rust
cargo test --manifest-path fuzz/Cargo.toml
```

That runs the target bodies as ordinary unit tests with a seeded
PRNG. The harness checks elapsed time after each call. Only a process timeout can stop a call that never returns.

For coverage-guided runs (nightly toolchain required):

```sh
cd rust/fuzz
cargo +nightly fuzz run --features libfuzzer delta
cargo +nightly fuzz run --features libfuzzer pack
cargo +nightly fuzz run --features libfuzzer tree
cargo +nightly fuzz run --features libfuzzer software_key_record
cargo +nightly fuzz run --features libfuzzer rpc_decode
```

## In-process minifuzz (`rpc_decode` pilot)

The default in-process harness is a bespoke splitmix64 loop
(`run_iterated_unit` in `src/lib.rs`). The `rpc_decode` target's unit
test instead drives the shared body through
[`minifuzz`](https://docs.rs/commonware-invariants) &mdash; the same
in-process property-test harness upstream commonware uses for its own
in-tree tests. It is a mutational fuzzer (smarter than uniform-random
bytes) yet still a plain `#[test]` on stable, and on failure prints a
`MINIFUZZ_BRANCH = 0x...` token that replays the exact case via
`Builder::default().with_reproduce("0x...")`.

`commonware-invariants` is a **dev-dependency only** (pinned to the
commonware train fixed in `rust/Cargo.toml`, `2026.11.x` as of this revision); the libfuzzer binaries never link it. The
same six guardrails apply: `with_search_limit(MAX_ITER)` caps iterations,
`with_seed(RNG_SEED)` keeps the run deterministic, and the body still
truncates to `MAX_INPUT` and runs under the per-iteration wall-clock cap.
This is a pilot &mdash; the other targets stay on the splitmix loop until the
pattern proves out (`commonware-invariants` is alpha upstream).

## Guardrails (non-negotiable)

Every target body must satisfy all six:

1. **At most 100 iterations per invocation.**
2. **Every iteration's input is at most 64 KiB.**
3. **Bounded allocations.** Input cap (2) plus per-op output caps inside
   `kit-core` keep the worst-case heap under ~1 MiB per iteration:
   - `delta::decode` caps its initial `Vec::with_capacity` at
     `result_len.min(base.len() + 2 * stream.len())` so a 9-byte
     stream claiming `result_len = u32::MAX` cannot pre-allocate 4 GiB.
   - `pack::PackReader` enforces `MAX_ENTRIES = 10_000_000` and
     `MAX_PAYLOAD = 4 GiB` with count × entry-frame-length lower-bound
     checks against the input slice before any `Vec::with_capacity`.
   - `software_key_record` truncates each input to 64 KiB before calling
     `EncryptedKeyRecord::decode`. The decoder's cursor checks every
     length-prefixed field against the remaining input before copying, so
     allocation is bounded by bytes already present in the capped input rather
     than by untrusted declared lengths.
   - The harness adds defensive pre-checks
     (`claimed_result_len > MAX_INPUT * 4`,
     `claimed_entries > 100_000`) that short-circuit before calling
     into core, so the most pathological inputs don't even reach the
     parsers.
4. **Time every iteration.** The default budget is 100 ms. The
   deterministic stored blob smoke allows one second for scratch filesystem
   reads and writes under load. The single-input runner retries a slow
   call once to allow for transient stalls.
5. **No `loop {}` or `while true {}` without a bounded iteration
   counter.**
6. **Seeded deterministic PRNG.** Inputs are synthesized from a fixed
   `u64` seed (`RNG_SEED`) so any failure reproduces exactly. Most targets
   use a splitmix64 PRNG (`run_iterated_unit`); the `rpc_decode` pilot
   drives the body through `minifuzz`, whose ChaCha8 sampler is seeded with
   the same constant via `with_seed` &mdash; also deterministic &mdash; plus a
   splitmix64 large-input sweep so the 8 KiB–64 KiB range stays covered
   (see the [In-process minifuzz](#in-process-minifuzz-rpc_decode-pilot)
   section).

## Known limitations

- PRNG-driven coverage is shallow &mdash; 100 iterations of random bytes
  will not find bugs that require deeply structured input. The fixed
  seed cases exist to cover the structurally interesting shapes
  (oversize counts, truncated headers, invalid modes, etc.) that
  random bytes rarely hit. Coverage-guided `cargo fuzz` runs fill in
  the rest.
- Some targets check only that decoding returns without panic. Others check
  round trips or agreement between implementations. Use independent golden
  checks for format conformance.

## Adding a new target

Use this checklist before landing a new target:

- [ ] Pick a parser with a clear input → output contract.
- [ ] Add the target body to `rust/fuzz/src/lib.rs` as a function
      `<name>_one_iteration(input: &[u8])` that enforces the six guardrails.
- [ ] Add a libfuzzer shim under `fuzz_targets/<name>.rs` calling the
      same body.
- [ ] Register the binary in `rust/fuzz/Cargo.toml` and document the parser and target above.
- [ ] Add a `#[test]` shim that invokes the body with fixed seeds.
- [ ] Add at least three hand-crafted fixed-seed cases: the happy path,
      one structural malformation, and one bounds-stress case
      (oversize-count / oversize-length style).

If you cannot satisfy the guardrails, do not land the target &mdash; leave
a note in this file explaining why it was deferred.
