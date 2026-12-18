# Changelog

All notable changes to kit are in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.13.0] - 2026-12-17

### Added

- `kit remote compact [<name>] [<branch>...]` merges the packs of each branch's pack chain on a remote into as few packs as the remote's limits allow, and replaces the chain with one node that lists them (SPEC-TRANSPORT §7.4). A clone then downloads a few packs instead of one per push, and a branch past 4,096 packs re-baselines again. The merged packs hold exactly the objects they replace, keep small edits as deltas, and leave every head where it was. A push that lands during the merge makes it read the chain again. A clone that is behind downloads the merged packs once. Nothing runs the step on its own.
- Repositories name the chunker that cuts their large files in `.kit/chunker`: `fastcdc-v1` or `fastcdc-v2` (SPEC-FASTCDC §11.3). FastCDC v2 tests 32 spread hash bits instead of the 16 lowest, so cut points depend on the last 48 bytes rather than the last 17. On the six workloads of the `chunker_dedup` bench it stores 1% to 40% fewer new bytes per edit (21% to 40% on text and images) and no longer runs text chunks to the 256 KiB forced cut, for 15% to 89% more chunk objects. Every write path, from `add` and `commit` to `status` and merge conflicts, cuts with the repository's chunker. `kit config chunker [<name>]` shows or changes it; a change applies to files stored afterwards, and stored files keep their ids. `kit_core` gains `Chunker::name`, `from_name` and `from_line`, `ObjectStore::chunker`, `set_chunker` and `chunker_of_head`, `ObjectSink::chunker`, `HashOnlySink::with_chunker` and `StoreError::UnknownChunker`.
- The git bridge exports FastCDC v2 repositories. A commit whose tree holds v2 files carries a final `kit-chunker fastcdc-v2` header, and reconstruction re-chunks that commit's files with v2 (SPEC-GIT-BRIDGE §6.1, golden vector 10). Commits of v1 history export byte for byte as before. A commit whose tree mixes v1 and v2 files is refused with `Refusal::MixedChunkers`. `kit_git_bridge::reconstruct` gains `chunker_of_commit`, `reconstruct_with` and `reconstruct_blob_with`, and `kit_git_bridge::translate` gains `translate_commit_with`, which take the chunker; the functions without `_with` keep FastCDC v1.

### Changed

- `kit init` creates FastCDC v2 repositories; `kit init --chunker fastcdc-v1` creates one that kit 0.12 cuts identically. `kit clone` keeps the chunker of the first chunked file at the cloned HEAD, and picks v2 when it has none. A repository without `.kit/chunker`, which includes every repository made by kit 0.12 and older, keeps FastCDC v1. kit 0.12 and older read v2 repositories, and they ignore the file, so they write v1 files into them; the mixed tree is valid, but the git bridge refuses to export its commits until those files are stored again with v2. A `.kit/chunker` this kit does not know refuses to open.
- The Rust transport uses ConnectRPC 0.10.0. Custom transports must support conversion of response body errors into a boxed, thread-safe error.
- Attestation transfers limit temporary storage and cancel pending downloads when a transfer fails.

### Fixed

- `kit+file://` accepts a worktree path and reads its `.kit` store without changing it. Invalid sources fail before Kit creates the destination.
- `kit keygen` rejects repository-relative output paths outside an initialized repository.
- `kit attest --predicate-file` canonicalizes JSON objects according to RFC 8785.

## [0.12.0] - 2026-11-29

### Added

- `kit log [<rev>] [--] <path>...` shows only the commits that change the paths, with git's default history simplification at merges. `--follow` continues the history of one file under its old name across a rename. `-p` and `--stat` show only the files at the paths.
- `diff`, `status`, `show` and `log -p`/`--stat` detect renames by similarity, as git does. A deleted and an added file at least 50% alike pair into one rename, scored with git's method, so the scores match git's (`R090`, `similarity index 90%`, `R90` in `status --porcelain=v2`). `-M[<n>]`/`--find-renames[=<n>]` takes git's threshold grammar, `--no-renames` turns detection off, and `-l<n>` sets the candidate limit (default 1000) past which only identical content pairs, with git's warning. `--stat` names both sides of a rename (`dir/{a.txt => b.txt}`), and a rename's patch now carries its mode lines and hunks.
- `kit reflog --recovery` lists the commits that `commit --amend`, `reset`, `rebase` and `stash pop` replaced, and the revision `recovery@{N}` names them, so `kit reset --hard recovery@{0}` undoes the last rewrite.
- `merge`, `cherry-pick`, `revert`, `rebase` and `pull` take `-X ours` and `-X theirs` (`--strategy-option`), which resolve every content conflict to one side while changes that do not conflict still merge; a paused rebase keeps the option. `merge -s ours` records a merge commit with the tree of `HEAD`, and `-s ort` and `-s recursive` name the default merge.
- `kit rebase -i` takes `edit` lines, which replay a commit and stop so it can be amended or followed by new commits, and `exec` lines, which run a shell command and stop the rebase when it fails. `kit rebase -x/--exec <cmd>` adds an `exec` line after each replayed commit. A paused rebase whose plan holds `edit` or `exec` marks its `actions` state file with a version line; any other plan keeps the format that 0.11 reads.
- `kit commit --fixup <rev>` and `--squash <rev>` write `fixup! <subject>` and `squash! <subject>` commits, and `kit rebase --autosquash` moves each one to just after the commit it names and folds it in, with or without `-i`. `rebase.autosquash = true` turns it on for `rebase -i`, and `--no-autosquash` turns it off.
- `kit rebase --update-refs` moves every other local branch that points at a replayed commit to its replacement, so a stack of branches stays stacked. With `-i` the todo list shows an `update-ref` line for each. The branches move only at the finish and only if none moved during the rebase; `--abort` moves none, and a branch checked out in another worktree is left out with a warning. `rebase.updateRefs = true` turns it on. A paused rebase that will move branches keeps them in a new `rebase-apply/update-refs` file.
- `rerere.enabled = true` records how each text conflict of a merge, cherry-pick, revert or rebase was resolved, and writes the same resolution into the file the next time that conflict appears, with its sides in either order. The resolution stays unstaged unless `rerere.autoUpdate = true`. `kit rerere status`, `diff`, `forget`, `clear` and `gc` inspect and maintain the cache in `.kit/rr-cache/` (SPEC-RERERE); `gc.rerereResolved` and `gc.rerereUnresolved` set how many days `gc` keeps entries.
- `kit grep` prints the lines of tracked files that match a pattern, from the worktree, the staged content (`--cached`) or revisions (with a `<rev>:` prefix), with `-i`, `-w`, `-v`, `-n`, `-l`, `-c`, `-q`, `-F` and several `-e` patterns. Patterns use Rust's `regex` syntax, large files are read a chunk at a time, and the exit status is 0 on a match and 1 on none, as in git.
- `kit describe` names a commit after the nearest tag that reaches it, as `<tag>-<n>-k<short id>`, with `--tags`, `--always`, `--abbrev`, `--long`, `--dirty`, `--match` and `--exclude`. kit writes `k` where git writes `g`, so a kit name never passes for a git one.
- `kit apply` applies unified diffs from `kit diff`, `git diff` or `git format-patch` to the worktree, the index (`--cached`) or both (`--index`), with `-R`, `--check` and `--stat`. A hunk applies only where its context matches exactly, and either the whole patch applies or nothing changes (SPEC-PATCH).
- `kit am` applies a mailbox of patch mails as signed commits, with the mail's `From:` as the author. A mail that does not apply pauses `am` in `.kit/am/` until `--continue`, `--skip` or `--abort`, and merge, cherry-pick, revert and rebase refuse to start meanwhile.
- `kit shortlog` groups the commits that `kit log` shows by author, with `-s`, `-n`, `-e`, `--format=json`, the revision and path rules of `kit log`, and `kit log` text on standard input, as git reads it.
- `kit log -L <start>,<end>:<file>` lists the commits that changed a range of lines, with the hunk of the range for each, and follows the range back through each edit as git does. It may repeat, and combines with `-n`, `--oneline`, `--first-parent` and `--format=json` (a `hunks` list).
- `kit archive` writes the tree of a revision as a tar or tar.gz archive, with `--prefix`, `-o` and path limits. The bytes depend only on the tree: entries in tree order, uid and gid 0, the commit's time, fixed modes and a pax global header with the commit id, as git writes it. Only the tree is read, and a chunked file streams one chunk at a time.
- `kit clone` and `kit fetch` read a `kit closure export` directory as a read-only `kit+closure://` remote, or from the path of its `MANIFEST.mkcl`, so history can travel on removable media. The fetch checks every pack, the closure and every signature as a network fetch does. `kit closure export` gains `--branch`, which records the branch the fetch publishes, and `--since`, which writes an incremental export for a receiver that holds the base. Either flag writes closure manifest version 2, which adds the branch, the bases and a checksum; an export without them keeps version 1.
- `kit range-diff` shows how each commit of a series changed between two versions of it, with the `=`, `!`, `<` and `>` lines of git and the diff of each changed pair. It pairs the commits by git's least-cost assignment, takes the ranges in git's three forms and `--creation-factor`, and bounds each side at 1,000 commits.
- `kit stash push -a`/`--all` also saves the files the ignore rules match, such as build output, and removes them from the working tree; `pop` puts them back. `kit stash branch <name> [<stash>]` creates a branch at the commit a stash was made on, switches to it, and pops the entry with its staged state. The entry is dropped only after the restore succeeds. `kit_core::worktree` gains `build_tree_including_ignored` and `kit_core::ops::stash` gains `save_paths_with`.
- `@{-N}` names the N-th previous HEAD of the tree, for N from 1 to 16, in `switch`, `checkout` and every revision argument, such as `kit log @{-2}`. Each tree keeps the record in a new `HEAD_HISTORY` file beside `PREVIOUS_HEAD`, which kit still writes, so an older kit keeps `switch -`; a record an older kit left stale reads as `PREVIOUS_HEAD` alone. gc keeps each recorded detached commit. `kit_core::refs` gains `read_head_history`, `nth_previous_head`, `record_previous_head` and `parse_previous_spec`.
- `kit log --grep` and `--author` take regular expressions, as git does, with `^` and `$` at each line of the message. Both repeat, and `-F`/`--fixed-strings`, `-i`/`--regexp-ignore-case`, `-E`/`--extended-regexp`, `--all-match` and `--invert-grep` work as in git. A pattern with no regex metacharacters selects the same commits as before.
- `alias.<name>` in the user config defines a command alias: `kit config alias.st "status -s"` makes `kit st` run `kit status -s`. A repository config or a `-c` override cannot set an alias, the `!` shell form is refused, a built-in command always wins, and an alias cannot expand to another alias. `kit config --get-regexp <regex>` lists the set keys whose names match, such as `alias.`. `kit_bin` gains `BUILTIN_COMMANDS` and `is_builtin`, and `libkit::config` gains `split_alias`, `valid_alias_name` and `read_user_aliases`.
- `merge`, `cherry-pick`, `revert` and `rebase` follow a file that one side renamed, found with the similarity detection of `diff`: the other side's edit goes to the new path instead of stopping as a delete/modify conflict. A rename against a delete is a rename/delete conflict, and two renames of one file to different names are a rename/rename conflict, each reported with every path. `log --follow` finds a rename with an edit too.
- A repository can be shallow: `.kit/shallow` records the commits where its history stops (SPEC-SHALLOW). `log`, `rev-list`, `shortlog`, `log -L` and `gc` stop at them, `log --decorate` marks each one `grafted`, and `kit closure verify --history` checks the window and refuses a record that does not name exactly the commits whose parents are absent. `merge-base`, `merge`, `diff A...B` and `range-diff` fail with "the merge base is beyond the shallow boundary" and the hint `kit fetch --deepen` when the base could lie beyond the record, instead of using a wrong base. `kit_core::shallow::window` computes the window and boundary of a depth-limited fetch, and `window_packs` writes its objects. `kit serve` answers the new `DownloadWindow` request and advertises it in `HelloResponse.download_window`, and the SSH transport fetches a window with it. A Connect server advertises it in `GetServerInfo.supports_download_window`, and the Connect transport fetches a window through `kit_client::Client::download_window`; `kit_sync::receive_window` stores the packs and checks the window before anything is named. `kit clone --depth N` makes a shallow clone, `kit fetch` gains `--depth`, `--deepen` and `--unshallow`, a fetch or pull in a shallow repository keeps the depth of each branch, and `kit rev-parse --is-shallow-repository` reports the record (SPEC-SHALLOW §8.4). Each writes the objects, then the record, then the refs, and checks the signature of each commit of the window and of no commit beyond it. A file or S3 remote refuses a depth. A branch write in a shallow repository with history proofs on no longer fails on the history that gc dropped: it publishes no first-parent ancestry.
- A shallow repository works with the rest of kit (SPEC-SHALLOW §6 and §7). A push checks that the remote head is present and an ancestor of the pushed tip inside the window, and refuses before it uploads anything when it is not, so a new branch, a forced push over a remote that moved, and an empty remote are refused. `kit verify` checks the window below the revision and prints a line that names the boundary, and the new `kit verify --full` checks the signature of each commit of the history and fails in a shallow repository. `kit verify-attest` reports an attestation about a commit beyond the boundary as beyond it, never as verified, and its JSON gains `beyond_shallow_boundary`. `blame` credits a line older than the boundary to the boundary commit with its `boundary` mark. `rebase` and `bisect` work inside the window and fail with the hint to deepen when they need a commit beyond it. `kit git export` refuses a shallow repository. `kit_sync::verify_history` checks the signatures of a history down to the boundary, `kit_core::ops::rebase::collect_commits_to_replay_within` and `kit_core::ops::bisect::next_step_in` take the record, and THREAT-MODEL.md §3.1 states what a shallow repository defends.

### Changed

- A checkout or clone of many small files is faster than git's on Linux and macOS. It keeps one read session for the whole checkout, writes blob bytes without an extra copy, skips stats it does not need, and writes files in parallel, up to 4,096 files per batch on two threads per core. On GitHub-hosted runners, kit clones 10,000 small files about 1.65x faster than git on Linux and about 1.3x faster on macOS.
- On Linux, a checkout writes each new file through an unnamed `O_TMPFILE` file and links it into place. On other Unix systems, such as macOS, a checkout creates a new file in place, as git does, so a crash during the checkout can leave a new file partly written at its final name. A file that already exists is still replaced through a temporary name and a rename, so its old or new content is always whole.
- A file of 1 MiB or more is hashed across the thread pool. The object id is the same for every size and thread count.
- The delta encoder compares eight bytes at a time when it extends a match, and object ids encode to and decode from hex faster. The output is the same.
- Reading the index and removing or dropping its entries no longer clones every path to rebuild the path map. On a 50,000 entry index that drops a tenth of its entries, the time falls from about 9 ms to about 1.2 ms.

### Fixed

- A blob write nested inside another on the same thread, as a checkout that restores a file while it writes another does, no longer panics on the shared write buffer.
- `kit log -L` prints a change that touched a line of the range even when the line diff aligns it with a neighbor: it matches lines as `blame` does.
- The line diff joins two runs of changed lines that can slide together into one hunk, as git does, instead of printing them apart: `l4 l0 l5 l5` to `l5` now removes the first three lines.
- `kit log -L` prints the `index` line of each file, `new file mode` for a created file, the function line after each hunk header, and `-1,0` for lines inserted at the top of a file that existed, as git 2.54 and later print them. Like that git, it clips the diff to each range in turn, so a change that two ranges share prints under both, a removal next to a range prints with it, and a range that only gets context prints nothing.

### Breaking

- `libkit::log::Filter` takes compiled `Patterns` for `author` and `grep` in place of strings, and gains `all_match` and `invert_grep`. A `--grep` or `--author` pattern that holds regex metacharacters, such as `.` or `(`, now matches as a regex.
- `libkit::diff::Request::renames` is an `Option<RenameOptions>` instead of a `bool`, and `libkit::diff::between_trees` takes the rename options as a fourth argument. `kit_core::ops::DiffEntry` gains `similarity`, `libkit::diff::FileStat` gains `old_path` and `libkit::status::Record` gains `similarity`.
- `libkit::log::Query` gains `paths` and `follow`, and `libkit::log::Entry` gains `paths`.
- `libkit::merge::Request` gains `strategy` and `libkit::rebase::Request` gains `favor`. `kit_core::ops::cherry_pick` and `kit_core::ops::revert` take a `Favor` as a fifth argument, and `kit_core::ops::rebase::RebaseState` gains `favor`.
- `kit_core::ops::rebase::RebaseAction` gains `Edit` and `Exec`, and `RebaseState` gains `exec`. `libkit::rebase::parse_todo` returns a `Plan`, `libkit::rebase::Request` gains `exec`, `libkit::rebase::Outcome` gains `Stopped` and `ExecFailed`, and `TodoError::EditUnsupported` is replaced by `TodoError::MissingCommand`.
- `libkit::rebase::Request` gains `autosquash`, and `libkit::config::Config` gains `rebase_autosquash`.
- `kit_core::ops::rebase::RebaseAction` gains `UpdateRef`, and `RebaseState` gains `update_refs` and `ref_updates`. `libkit::rebase::Request` gains `update_refs`, `Plan` gains `update_refs`, `Outcome::Finished` gains `updated_refs`, and `libkit::config::Config` gains `rebase_update_refs`.
- `libkit::merge::Request` and `libkit::rebase::Request` gain `rerere`, and `libkit::merge::resume` and `libkit::rebase::resume` take the rerere settings, plus an observer for `merge::resume`. `libkit::conflict::Event` gains `ReusedResolution`, `RecordedPreimage`, `RecordedResolution` and `RerereWarning`, and `libkit::config::Config` gains `rerere_enabled`, `rerere_auto_update`, `gc_rerere_resolved` and `gc_rerere_unresolved`.
- `kit_core::verify::ClosureManifest` gains `branch` and `bases`; `ClosureManifest::new` builds one without them. `kit_core::verify::VerifyError` gains `ClosureManifestChecksum` and `ClosureExportOptions`. `libkit::transfer::Scheme` gains `Closure`, and `libkit::transfer::Error` gains `Closure`.
- `kit_core::ops::merge::Conflict` and `kit_core::ops::conflict_state::ConflictRecord` gain `rename`. `merge_trees` and `merge_trees_favoring` detect renames; `merge_trees_with` takes `MergeOptions`, whose `renames: None` merges path by path as before. Conflicts come sorted by path.
- `libkit::log::lines::FileHunks` gains `old` and `new`, the blob and mode of the file on each side.
- `kit_core::refs::load_shallow_boundaries` and `write_shallow_boundaries` are gone; the new `kit_core::shallow` module reads and writes the record, canonical and under `shallow.lock`. `kit_core::ops::graph::AncestorError` gains `BeyondShallowBoundary`, `kit_core::ops::gc::GcRootsError` gains `Shallow`, `libkit::log::Error` gains `Shallow` and `BeyondBoundary`, and `libkit::merge::Error` and `libkit::diff::Error` gain `Shallow`. `kit_core::shallow::window_packs` returns each pack with its key. The captured `kit serve` sessions now carry `download_window` in their `HelloResponse`. `kit_sync::RemoteSource` gains `supports_download_window` and `download_window`, `kit_sync::SyncOptions` gains `depth`, `kit_sync::SyncError` gains `Window`, `Shallow`, `NotShallow` and `BeyondShallowBoundary`, and `libkit::transfer::Error` gains `Shallow`.
- `kit_sync::PushError` gains `ShallowWithoutBase` and `ShallowBaseOutsideWindow`. `kit_core::ops::blame::BlameOptions` gains `shallow`, `kit_core::ops::bisect::BisectError` gains `Shallow`, and `libkit::blame::Error`, `libkit::rebase::Error` and `libkit::git::Error` gain `Shallow`; `libkit::git::Error` also gains `ShallowExport`.

## [0.11.1] - 2026-11-26

### Added

- A server can refuse a ref with a typed `ContentWithheld` detail on `permission_denied`. Clients report "Part of this Kit is withheld." and never retry. A client that predates it reports access denied.

## [0.11.0] - 2026-11-26

### Breaking

- Only SSH clients switch to paged ref listings. A 0.10 client still works
  with `kit serve` 0.11 because an unpaged request gets the whole listing
  in one frame, up to the original size limit. A 0.11 client can still list
  branches from a 0.10 server within that limit.
  `ListRefs` and `ListRefsView` gain `page_size` and `page_token`. Their
  responses and response views gain `next_page_token`. `RefListing::OneFrame`,
  `MAX_TAG_LISTING_BYTES` and `TagPushRejection::TooManyTags` are gone, and the
  numeric discriminant of `RefListing::Eventual` changes from 2 to 1.
- Enable `kit-rpc/json` for proto3 JSON or when another dependency enables
  `connectrpc/json`. Enabling `transport` or `transport-messages` alone now
  gives you the binary protobuf API.
- Fault-injection matches on `SyncStep` must handle `Writeout` and `Flush`.
  The new `kit_core::durable` module replaces the internal `atomic` and
  `flush` helpers.
- `kit clone --no-checkout` leaves no index. The first checkout in a
  repository without an index treats existing files as untracked.
  `SyncOptions::with_checkout(false)` opts library callers into this mode.
- `StoreError::HashMismatch` now includes `pack`. New error variants cover
  oversized trees (`TreeTooLarge`), non-commit branch tips
  (`BranchTipNotCommit`), transient HTTP responses (`ServerStatus`),
  overlapping remote names (`OverlappingName`), and config lock failures
  (`ConfigError::Lock`). Commit and conflict handling can now return
  `MergeStateIncomplete`, `OperationStateIncomplete`, `ReadPullState`,
  `PullUnfinished`, or `AbortWithoutList`.
- Linked worktrees need a registered state directory and matching backpointer.
  Run `kit worktree repair <path>` after moving a worktree by hand. Discovery can
  return `NotRegistered` or `BackpointerMismatch`.
- Git bridge commands reject unsafe state files and staging mirrors with
  unexpected files or config. Remove a rejected staging mirror and rerun the
  command to rebuild it.
- Tree expansion and fetch decoding have aggregate limits. Raise
  `WindowReader`'s `max_decoded_bytes` to cover a whole pack. Diffs show blobs
  over a million lines as binary, and merging them can report a conflict.
- Fetch refuses a non-commit branch tip and a file remote refuses special
  files. Pull returns `UpToDate` when the local branch is ahead. An interrupted
  pull can block commit until the restore finishes.
- A non-soft reset clears interrupted pull, merge, cherry-pick and revert
  state. Commit checks unfinished operations, and abort or continue preserves
  a commit the operation already made.
- On case-insensitive filesystems, ref lock names change for upper-case refs.
  Use one version of kit when writing to the same repository.
- Worktree removals and writes now check each parent directory and reject
  paths that pass through a symlink or a non-directory ancestor.

### Added

- `kit clone --no-checkout` (`-n`) fetches, sets the branch and HEAD, and writes no worktree file and no index; `kit checkout <branch>` fills the worktree later. `kit_sync::SyncOptions` gains `checkout`, set with `with_checkout`.

### Changed

- A push sends a changed same-path blob of more than 16 MiB, a file `kit merge` stored in one piece, whole and no longer as a delta over its old version.
- **Breaking:** `kit-rpc` no longer turns on proto3 JSON through `transport` and `transport-messages`: the serde impls on the transport messages and the ConnectRPC JSON codec are behind the new opt-in `json` feature, so an embedder that does not use JSON compiles none of it. Kit's own client and server speak binary protobuf and are unchanged on the wire. A crate that relied on the implicit JSON enables `kit-rpc/json`, and so does any build that has `connectrpc/json` on, including through connectrpc's default features.
- `kit-rpc` compiles its checked-in generated code as ordinary source: it has no build script and no build dependencies, so no crate that depends on it builds `buffa-build`, `buffa-codegen`, `buffa-descriptor`, `connectrpc-build`, `connectrpc-codegen`, `prettyplease` or `anyhow` for it. The generators moved to the unpublished `kit-rpc-codegen` crate, which `scripts/regen-rpc-proto.sh` and `scripts/regen-transport-proto.sh` run.
- `kit checkout` in a repository with no `.kit/index` file, as `kit clone --no-checkout` leaves it, is the first checkout, as in git: nothing is tracked yet, so no file counts as a local change and no tracked path is removed. A file the checkout would write over still refuses it.
- SSH clients now read ref listings a page at a time when the server supports paging. Kit 0.10 clients still get the whole listing in one frame up to the original size limit.
- `kit_core::protocol::RefListing::OneFrame`, `kit_sync::push::MAX_TAG_LISTING_BYTES` and `TagPushRejection::TooManyTags` are removed. A tag push no longer refuses a create over a single-frame listing bound. A push of tags to a `kit serve` that predates paging is not bounded either, so a tag listing there that grows past one frame fails for every client until that server is upgraded. The `tag listing failed` message no longer says "possibly too many tags".
- `kit commit` of a plain commit no longer reads every tree of the new commit to rebuild the index it already holds, and no longer writes it again; a commit with a staged removal, a merge or an amend still rebuilds it.
- `kit add` of files that are unchanged, and `kit add -A` or `-u` on a clean tree, no longer rewrite the index.
- The applied-packs, verified-tip, checkpoint and cursor records are written with a temporary file and a rename and no device flush, since they only save work; a push saves 2 flushes and a fetch 4. The remote-tracking ref stays durable.
- `kit pull` leaves `HEAD` alone when it already names the pulled branch.
- `kit add` and `kit commit` make 3 full flushes on macOS in place of 4, and an amend does too (a commit that concludes a merge makes 4): the bytes of the objects and of the new ref, then the names of the objects and the bytes of the index, then the names of the ref and of the index share one flush each. Nothing changes on disk. For library users, `WriteBatch::commit_in` makes a batch's objects visible on the flushes of a `kit_core::durable::Group`, and `kit_core::refs`, `kit_core::index` and `kit_core::ops::recovery` stage a write on a group.
- On macOS, each object of a batch gets an `fsync(2)` writeout in place of `F_BARRIERFSYNC`; the batch's full flush still makes the objects durable before a ref or the index names them.
- `kit status`, `kit add -A` and the safety check before a restore, such as `kit pull`'s, take the `lstat` of the tracked files on the thread pool before they walk the worktree, as git's `core.preloadindex` does, so they wait less on a tree of thousands of files. A tree below 512 tracked files, a machine with one thread and a wasm build stat each file as they reach it. For library users, `kit_core::worktree::TrackedStats` holds the stats.
- `kit pull` reads each directory of the worktree once for its safety check, not twice, and no longer walks the directories its restore leaves alone a third time, since the safety check has refused every untracked path outside the ignore rules there already. For library users, `kit_core::worktree::DirListings` and `build_tree_filtered_listed_with_source` return what the walk read, and `kit_core::ops::restore::restore_tree_to_worktree_gated` is the restore for a caller that has run that check.
- `kit_client::Error` gains `ServerStatus { status }`, returned for a 5xx or 429 answer whose body is not Connect error JSON; `kit_sync::ClientSource` and `kit_transport_connect::ConnectTransport` map it to a server error.
- Automatic maintenance ignores the mark of an earlier out-of-budget step once that step is more than a day old, so only two out-of-budget steps within a day wait 30 days; one that ran days earlier no longer counts.
- **Breaking:** `kit_core::StoreError::HashMismatch` gains `pack`, the local pack that held the mismatched bytes (`None` for any other source), and the message names it.

### Fixed

- `kit stash apply` and `kit stash pop` read a stash saved by kit 0.8, which has no scope marker, as a full stash, in place of refusing it as an invalid format.
- The git bridge refuses a state file that is a link or not a plain file (`map`, `refs`, `refs-import`, the stamps, the retained `raw/` objects and their temporary files), in place of reading or writing through it; delete the file and rerun.
- `kit git fetch`, `pull`, `export` and `verify` refuse a staging mirror under `.kit/git/<name>/repo.git` whose git config or layout is not one kit wrote: a link or special file anywhere in it, a `commondir`, `config.worktree`, `gitdir` or alternates file, a repeated config key, or a config key that `git clone --bare` and `git init --bare` do not write. Delete the mirror and run the command again to rebuild it; a mirror that an `init.templateDir` added keys to needs this once, and new mirrors are created with an empty template.
- A linked worktree must be registered under the repository's `.kit/worktrees/` and point back to the tree. Run `kit worktree repair <path>` after moving one by hand. For library users, `kit_core::layout::discover_unverified` is the lookup without this check, for `worktree repair`, and `DiscoverError` gains `NotRegistered` and `BackpointerMismatch`.
- `kit closure repair-indexes` no longer stops at the first damaged pack: it rebuilds the indexes of the healthy packs, and then reports every damaged pack, a damaged pack that lost its index included, in one error.
- A tree that expands to more than 2,000,000 files (or 4,000,000 entries counting directories, so a chain of empty directories too), or to paths an index file could not hold, such as a chain of trees that each name the level below twice, is now refused before anything is built or written, by `index::from_tree`, the restore and `check_nested_repositories`, and so by `kit clone`, `kit pull`, `kit checkout` and `kit status`. `diff_trees` and `merge_trees` add no pass over unchanged trees: each walk counts the entries it compares, and the entries of the subtrees only one side has (a diff counts the old side's and the new side's separately, so a renamed directory counts once on each side), files and directories both, and stops at 4,000,000 entries or twice an index file's bytes of paths, so two trees that differ at every path, or a wide tree of names that share one large subtree, are refused too. The size is memoised per tree, so a chain of 40 trees fails in milliseconds and not after a walk of every path. `kit_core::StoreError` gains `TreeTooLarge`, and `kit_core::{MAX_TREE_LEAVES, check_tree_leaves}` are public.
- `kit gc` no longer stops on a recovery log whose last line was cut short by a crash or a full disk: readers ignore a last line without its newline, `record` cuts it off before it appends, and a tab in the branch field fails the parse, and appends from linked trees take a `recovery-log.lock`, so a later entry is no longer glued to the torn bytes and left out of the gc roots.
- `.kit/config` is written with an fsync of the file and of its directory, and `kit remote`, `kit config` and the upstream a push or `kit branch` records read and write it under one `config.lock`, so commands that run at once keep every change.
- An unreadable `gc-auto` stamp is replaced by the stamp of a step that never ran, so the next automatic maintenance step is due again at the floor and not a week later.
- `kit init` and `kit clone` into a `.kit` that a killed `init` left with no format marker and no objects now start over, and no longer report an existing repository.
- A per-object write that creates a loose shard directory now flushes `objects/`, so the directory entry survives a power loss.
- `kit diff`, `kit show`, `kit log -p`, `diff --stat`, the pull and merge diffstat, `add -p` and the 3-way merge now build no line table for a blob of more than 1,000,000 lines. The diff shows it as binary ("Binary files differ"), and the merge records a conflict. `kit blame` counts the lines of a file before it splits it, so a file over its 100,000-line limit is refused without a per-line allocation. A blob of newlines used to cost about 120 bytes of memory per byte.
- A fetch refuses its packs once they decode more than 1 TiB together plus 2 Mi bytes for each wire byte of the packs it read (`PackfileTooLarge`), a limit that the packs a kit writer makes never reach. Packs of older writers that hold a delta of a same-path blob over 16 MiB can pass the ratio, and the 1 TiB absorbs them: it takes over a thousand such deltas over bases of 1 GiB to run a fetch out. Before, each pack had its own cap with a 2 GiB floor and nothing totalled them, so a fetch of many tiny packs could decode 2 GiB from each. A retry of a chain decodes its packs again and is charged again. `PackReader::stage_verified` (hidden) takes the fetch's `kit_core::pack::FetchDecodeBudget`.
- A delta base read from the store counts toward what a fetch decodes each time the file reader reads it, so a pack of many windows over one stored base spends the fetch's budget for each window. The reads do not count toward the cap of the pack.
- `kit_core::pack::window::WindowReader` keeps a running total of the sizes its zstd entries decompress to and refuses the entry that passes `max_decoded_bytes` (`PackfileTooLarge`), so the limit now caps the whole run and not only each entry; it checked each entry alone before and a 35 KiB pack could deliver 1 GiB against a 32 MiB budget. A reader resumed from a cursor counts from zero. A host that streams sealed packs with a `max_decoded_bytes` under 1 GiB now needs 1 GiB to read every pack a writer seals, and a pack sealed before 0.8.0 can decode past 1 GiB, so a host that streams those needs a larger `max_decoded_bytes`.
- `kit ls-tree -r` stops at the 128-level nesting limit that checkout uses and prints "tree nesting exceeds 128 levels", where a hostile chain of nested trees overflowed the stack.
- Long `kit status`, `kit clean`, the commit summary, the conflict lines of `merge`, `cherry-pick`, `rebase` and the conflict notes, and the `cherry-pick` and `revert` unresolved-marker errors now quote a file name that holds a control character or a non-ASCII byte, as `kit status -s` and git do. The restore and pull refusals and the `merge --continue` and `rebase --continue` marker errors write a control character in a file name as `\u{..}`. A name cannot write an escape sequence to the terminal. `kit_sync::SourceError` now escapes control characters in the text that came from a remote (`RemoteError`, `InvalidRef`, and the message of `Remote`) and cuts that text to 256 bytes, as `TransportError` does.
- `kit remote add` and `kit remote rename` refuse a name that is a path prefix of another remote's name (`team` and `team/upstream`), or the reverse, because the two would share a directory of tracking refs, and a fetch or prune of one changed the other's. `libkit::remote::Error` gains `OverlappingName`.
- `kit verify-attest` no longer panics on a key id whose 16th byte is inside a multi-byte character.
- `SECURITY.md` lists 0.11.x as the supported version.
- `kit fetch`, `pull` and `clone` now check that the tip of each remote branch is a commit or a remix before they write its tracking ref. A branch that points at a tree, a blob or another object fails the fetch with `remote branch '<name>' points at a <type>, not a commit`, and no tracking ref is written for it. `kit_sync::SyncError` and `libkit::transfer::Error` gain a `BranchTipNotCommit { branch, found }` variant.
- A file remote no longer blocks `kit clone`, `fetch`, `pull` or `push` when a pack, a packmap or a ref file in it is a named pipe, a device or a socket. kit opens these files without blocking and refuses one that is not a regular file before it reads, with `ref file is not a regular file`; a directory of other refs still reads as no ref.
- The repair after a missing object now flushes the fetch-records directories after removing the verified-tip and applied-packs records, so a power loss cannot bring them back and undo the repair.
- `kit commit` now refuses, and `kit status` warns, while a pull that stopped partway has moved HEAD to the pulled commit and left the index holding the pre-pull entry at a path the pull changed; before, a plain commit recorded a signed revert of the pulled change and `commit -a` recorded the half-restored files. `kit pull` finishes the restore. For library users, `libkit::commit::unfinished_pull` makes the check, and `libkit::commit::begin` and `create` return the new `Error::PullUnfinished` and `Error::ReadPullState`; `kit_core::ops::pull_state::PullState::at_head` reads the record that HEAD names.
- On a case-insensitive disk, two spellings of one branch (`main` and `Main`) now share one ref lock, and `kit switch`, `checkout`, `worktree add` and `branch -d`/`-m` treat them as one branch when a sibling tree has it checked out, so two trees can no longer commit to one branch file and lose commits. The lock file names of refs with upper-case letters change, so an older and a newer kit running on one repository at once do not exclude each other for those refs.
- `kit worktree remove` takes its locks before it checks the tree for local work, so a file staged while it waits is no longer deleted.
- `kit clone`, `fetch` and `pull` over `kit+ssh` no longer fail for a repository whose branch listing is over one 1 MiB frame (about 13,400 branches with 30-character names, or 1,930 with 495-character names). `kit serve` pages the listing.
- The automatic maintenance step no longer deletes an old pack that lost its index unless its collection ran its mark and found no live object needing the pack; `kit closure repair-indexes` now rebuilds the index of such a pack after verifying it.
- A pack or index with a wrong version field in one local pack pair is now reported as damage to that pair, which readers skip, instead of making every packed object unreadable with an "update kit" message; a pair whose two files carry the same newer version still asks for a newer kit.
- A local pack index with an id outside its fanout bucket is now reported as damage naming the pair, not as a missing object; a pair that fails to open fails short-id lookups and listings only for the shards it can hold, and the repair hint appears only when the index is the damaged file.
- `kit gc` drops loose duplicates in batches like pack retirement, so one exclusive lock hold stays short, and counts those holds in the reported hold.
- A 5xx or 429 answer with a non-Connect body, such as an edge or proxy error page, is now `SourceError::ServerError` (or `TransportError::ServerError` from `ConnectTransport`) with the transient class and no longer `InvalidResponse`, so a caller can retry the clone; other statuses with such a body stay invalid.
- A push now skips uploading an attestation pack that is already on a file or S3 remote only when the remote holds it at the pack's own length, so a pack left truncated or damaged there is repaired by the next push; ssh and connect remotes, which report no length, keep skipping a pack by name.
- `kit pull` on a branch that is ahead of the remote now prints "Already up to date." and exits 0, as git does, and changes nothing. For library users, `kit_sync::pull` (and `libkit::transfer::pull_*`) now returns `PullOutcome::UpToDate` instead of `SyncError::NonFastForwardPull` when the local branch is ahead. A branch that has diverged from the remote still fails with "would not fast-forward".
- `kit serve` on a path that is not a kit repository, or that does not exist, now prints `kit serve: <path>: not a kit repository` on standard error, so an ssh client sees the cause and not only a failed handshake. It keeps exit 65 (not a repository) or 66 (no such path) and writes nothing to standard output.
- `kit reset --hard` now ends a merge, cherry-pick or revert in progress, as git does, so the next commit no longer records the discarded merge as a second parent. `kit status` names an operation in progress.
- The state of a merge, cherry-pick or revert is now written with temp, sync and rename, and its head marker last, so a failed write (a full disk, for example) leaves no operation in progress. `kit commit` refuses a merge that has no conflict list. For library users, `kit_core::ops::conflict_state::clear_operation_state` clears the three.
- `kit merge --abort`, `kit cherry-pick --abort` and `kit revert --abort` now treat an operation result tree that the store cannot read as absent, instead of failing with `check operation changes`.
- `kit reset` in every mode but `--soft` now ends a merge, cherry-pick or revert in progress, and drops the record of a pull that stopped before its restore, so a later commit of the pre-pull version of a pulled file is no longer refused.
- `kit merge`, `kit cherry-pick` and `kit revert` record a paused operation before they write its conflict markers, and its conflict list after, so a crash between the two leaves an operation that `--abort` can undo and that `--continue` refuses, and never markers with no operation behind them. `kit_core::ops::conflict_state` gains `begin_merge_state`, `begin_cherry_pick_state` and `begin_revert_state`.
- A new conflicting merge, cherry-pick or revert clears any conflict list left by an earlier operation so a partial write cannot be continued with stale state.
- `kit commit` during a cherry-pick or a revert now refuses while a conflict has markers or is not staged, and when the operation's conflict list is missing, as it does for a merge, and ends the operation when it commits, so a later `--abort` cannot move the branch back over the commit. `libkit::commit::Error` gains `OperationStateIncomplete`.
- `kit merge --abort` keeps a file that the merge added and the user then edited and stopped tracking with `kit rm --cached`, as git does.
- `kit merge --abort` when a crash left the merge state over a finished merge commit now clears the state and leaves the branch on the merge commit, where it moved the branch back and left the commit for `gc` to delete.
- `kit cherry-pick` and `kit revert` with `--abort` or `--continue`, `kit merge --continue`, and `kit commit` over a merge, no longer drop or repeat a commit that a stop left the operation's state over: when `HEAD` already is the commit that the operation made, they clear the state and keep the branch where it is, where an abort could move the branch back over the commit, a continue wrote a second commit, and a commit wrote a sibling of the merge commit. A cherry-pick or revert is taken as over only when the index also holds the commit's tree, so a paused one whose `HEAD` moved to another commit stays live. With `--format json`, `--abort` then reports the kept commit as `hash`.
- `kit merge --abort`, `kit cherry-pick --abort` and `kit revert --abort` of an operation that a stop left with its conflict files and no conflict list now say to run `kit reset --hard -f`, as the abort cannot tell the conflict files from changes of your own.
- Removals and conflict writes no longer follow a symlinked parent directory: `kit reset --hard`, `kit rm`, `kit checkout`, stash and the conflict steps of merge, rebase and cherry-pick leave a path alone when a parent of it is a symlink or is not a directory, and no longer treat a spelling of `.kit` as a path to remove or write. A restore also refuses a name that the filesystem treats as `.kit` at any depth, not only at the root. `kit_core::worktree` gains `path_under_real_dirs` and `path_for_write` for callers that remove or write a worktree path.

## [0.10.0] - 2026-11-22

### Upgrading from 0.9

- **Breaking:** A repository this version created or wrote to holds the packed marker `bmt-v2\nP`, and kit 0.9 and older refuse it. Open such a repository with kit 0.10 or newer. Kit 0.9 exits with status 1 and prints a line like the one below. `fetch`, `push` and `pull` print `error: fetch: store: `, `error: push: store: ` and `error: pull: store: ` in place of `error: not a kit repo: `, and the rest of the text is the same. Its advice to export with kit 0.7.3 is wrong for this case: the remedy is to upgrade kit.

  ```text
  error: not a kit repo: repository object-addressing format is Some("bmt-v2\nP"), expected "bmt-v2". This kit cannot read the repository. To move a `bmt-v1` repository, run `kit git export` with kit 0.7.3, then `kit git import` with this kit, or commit a checkout into a new `kit init` repository. See docs/specs/SPEC-MERKLE-OBJECTS.md.
  ```
- Any command that writes objects in a 0.9 repository switches its format for good, and nothing switches it back. Examples are `add`, `commit`, `stash`, and a `fetch` that finds the remote changed or runs with `--prune`, even if it downloads nothing. A command that only reads, such as `status` or `log`, leaves it alone. Keep a copy if you still need 0.9 on the repository.
- Kit 0.9 and older reject `gc.auto` as an unknown config key, in the repository config and in the user config (`$XDG_CONFIG_HOME/kit/config`), so remove the key before running one of them.
- Embedders that build kit-core with `history-mmr`, or that cross-check kit proofs with the upstream verifiers, must move to Commonware 2026.11.0 together with kit.

### Added

- Fetch, pull and clone (which runs pull) run best-effort local pack maintenance after applying packs or pruning remote-tracking refs, and `kit commit` runs it after it publishes. Set `gc.auto = false` to disable it.
- Garbage collection retires wholly dead local packs after grace and reports packed garbage in dry runs.
- Garbage collection rewrites packs that hold mostly garbage, merges small packs and retires duplicate packs by copying what must survive into new packs first. A pack is rewritten only when a quarter or more of its payload is garbage, so less than a quarter of an old pack's bytes can stay dead after `kit gc`.
- The maintenance step after fetch, pull, clone and commit also rewrites, merges and retires covered local packs, copying at most one 64 MiB output pack per step. It stops with nothing retired when it meets damage. A budget that runs out in the copy, or a copy that fails on a full disk, defers only the copy; wholly dead packs still retire and the report says `over_budget` or `failed`. The JSON report adds `packs_rewritten`, `packs_merged`, `packs_retired_covered` and `bytes_copied`.
- Pack retirement takes the exclusive `format` lock once per batch of at most 32 items, so a writer waits for one batch and not for the whole retirement. `kit gc` reports the longest hold and the number of holds.
- A batch of pack retirement holds the exclusive `format` lock for at most 32 items and 256 MiB of pack and index files, so on Linux the median hold of 64 MiB packs is about 15 ms. On macOS (Apple silicon, APFS) each hold ends with two directory flushes, and holds of up to 124 ms were measured on a store of 28.7 GiB.
- The maintenance step after fetch, pull, clone and commit verifies wholly dead packs oldest first and retires those it checked when its 5 second budget ends, instead of retiring none, so a store with many dead packs reaches the state of a manual `kit gc` in a few steps. A step that retired something and left work runs again an hour later, even under 32 packs.
- `kit commit` runs the due maintenance step after it publishes, so a repository that never fetches no longer builds up packs. The step prints only its maintenance line on standard error, and `kit add` alone does not run it. A step that has never run is due as soon as the store holds 32 packs, and not a week later. After that it is due again once the store holds 32 more packs than the last finished step left.
- `kit commit`, `kit fetch` and `kit pull` can take up to about 5 seconds longer when a maintenance step is due, and longer when it retires packs. The first commit after a large `kit add` runs a full step: after adding 16 GiB (265 packs) it took about 1 s instead of 0.25 s on macOS and used several seconds of CPU on several threads. It happens once; the next commit is back to its usual time. Set `gc.auto = false` to turn the step off.
- A `kit clone` that finds fewer than 32 pairs leaves an empty maintenance stamp, so the first fetch or commit that finds 32 pairs runs a full step. A clone that finds 32 or more pairs runs the step itself.
- `gc.auto` is listed by `kit config`, and `kit config gc.auto false` sets it.
- The `collection` value of the maintenance JSON can be `progress`: the step retired or copied what its limits allowed and left planned work, and the next step is due in an hour.
- The library default `kit_sync::SyncOptions::auto_maintenance` is `true`. An embedder that calls fetch, pull or clone through `kit-sync` or `libkit` gets the maintenance step unless it calls `with_auto_maintenance(false)`.
- A maintenance step that ran out of its budget and retired nothing is due again in an hour, and waits 30 days only when the next attempt runs out of budget too. A step whose budget ends inside the last wholly dead pack keeps the packs it verified, and the later copy waits for the next step.
- A batch counts a small file toward opening a pack only when its blob is new, so an add of 65 files with one new blob stays loose.
- `kit gc` prints one line to standard error when retirement stopped because a fetch, push or add held the store lock. The exit code does not change.
- `kit gc` prints `warning: kept damaged local pack: …` for each local pack it found damaged and kept, and `warning: kept the local packs gc meant to rewrite or merge: …` when copying the packs it meant to rewrite or merge failed. The exit code does not change.
- Garbage collection drops loose objects when a verified, durable packed copy can take their place.
- The full local integrity scan clears fetch records when it detects a damaged pack so the next fetch can repair it.
- Fetch and clone pack every object up to 262,154 bytes, chunks included, so a clone of large files no longer leaves one loose file per chunk. Once activated, the repository requires a reader that supports local packs, so a repository a 0.10 fetch or clone wrote to needs kit 0.10 or newer.
- `kit add`, `kit add -u`, `kit commit -a` and `kit stash` write the chunks of a large file into local packs in a repository that declares capability `P`, so adding a large file no longer leaves one loose file per chunk.
- `kit add` seals a full local pack on a background thread while it hashes and writes the next one, so adding many large files is faster.
- The seal of a local pack digests the pack file on a pool of up to 8 threads, so adding or fetching many large files spends less wall time in the seal.
- Fetch and clone seal each local pack on a worker thread while they receive the next window, so up to two windows are staged at once. On Linux a fetch of 1 GiB in four large files takes as long as 0.9 (3.2 s against 3.3 s), and a fetch of 1 GiB in files of 300 kB to 1 MB takes about as long as 0.9 (0.96 of its time on a quiet host). On macOS (Apple silicon) that fetch takes 2.1 s against 8.1 s, and a clone 3.1 s against 9.3 s. The peak memory of a clone of 1 GiB of large files was about 29 MiB higher than 0.9 on macOS (median of six runs, 241 to 257 MiB against 216 to 220 MiB), and lower than 0.9 on Linux (97.5 against 106.7 MiB in the fetch of 1 GiB in four large files).
- `kit add`, `kit add -u`, `kit commit -a` and `kit stash` write the small files of a large batch (past the first 64, up to 16,384 serialized bytes each) into local packs in a repository that declares capability `P`, so adding 100,000 small files makes a few packs and about 150 syncs where it made one loose file and one sync each. Smaller batches and larger files keep the loose path.
- Fetch continues an interrupted S3 or hosted pack download with a `Range` request when the server's first answer had a strong `ETag`, and reads the pack again from its start on any other answer. The whole pack is still verified against its key.
- Fetch keeps a verified pack whose apply failed, so a retry reads it from disk instead of downloading it again. The cache holds at most four packs for seven days, and does not keep a pack longer than 1 GiB.
- `FetchReport::savings` and the `DownloadResumed`, `DownloadRestarted` and `PackReused` events report the bytes a fetch did not download again.
- Read and verify raw local object packs in repositories that declare capability `P`.
- Run `kit closure repair-indexes` to rebuild damaged local pack indexes from verified packs.

### Changed

- **Breaking:** The Commonware crates move to 2026.11.0. Roots, proofs and ids do not change. The new `ruint` and `ruint-macro` crates enter the dependency tree through `commonware-codec`. A program that builds kit-core with the `history-mmr` feature or that cross-checks kit proofs with the upstream verifiers must use Commonware 2026.11.0 too, because the upstream inclusion verifiers take their arguments in a new order.
- Fetch and clone of large files hash each packed object once on the way into a local pack, where each was hashed four times in all, so a fresh fetch or clone of 1 GiB of large files on Linux no longer costs more CPU than 0.9.
- A new repository starts with the packed marker, and the first object write by this version activates an older loose repository, so a local-only repository no longer waits for its first fetch. **Breaking:** Kit 0.9 and older cannot open a repository that this version created or wrote to.
- Re-pushing a large file after an edit that shifts chunk boundaries pairs deltas only inside the runs between unchanged chunks, so the CPU cost follows the edit instead of the file size. A run of more than about 512 chunk reads is first probed with a sample of its chunks, and one that shares nothing with the old file where it sits is sent without deltas, so a rewritten region costs a sample, not the region. A run that shares content is paired as before, within 131,072 chunk reads per file and 1,048,576 per push.
- Re-pushing a file that grew past 1 MiB sends the chunks it shares with its old single-object version as deltas against that version, within a per-file read and pair budget. The search stops after 16 chunks in a row that share nothing with that version.
- Re-pushing a rewritten large file to a `kit serve`, `kit+file` or direct `kit+s3` remote sends its new chunk manifest as a delta against the manifest the remote holds when that is smaller, so one edited chunk of a 1 GiB file no longer sends the whole manifest. Hosted remotes keep full manifests.
- Local writes reuse matching objects in packs, keeping unchanged chunks out of loose storage.
- Fetch and clone write each object above 262,154 bytes once, to its final file, and no longer copy it through a spool and read it back, so a clone of such files reads and writes no more bytes than 0.9 did.
- Garbage collection checks a packed chunk by its head and frame length instead of reading and hashing its payload, so the mark costs one small read per chunk.
- Opening a local pack no longer holds the shared handle-cache lock, so concurrent reads and the garbage collection mark no longer queue behind one slow open.
- The garbage collection mark reads a packed chunk head, and a packed object of at most 16 KiB, in one read instead of three or four. The local pack handle cache keeps up to a quarter of the open-file limit (96 to 1,024 files), looks a handle up in a hash table, and closes an evicted file after it releases the lock, so a warm `kit gc -n` on a store of hundreds of packs no longer queues on that lock or reopens packs.
- The `kit` command raises its soft open-file limit to at most 8,192 (never above the hard limit) at startup, so where the default is low (256 on macOS) the pack handle cache holds up to 1,024 handles and a warm `kit gc -n` on hundreds of packs no longer reopens packs.
- **Breaking:** `ops::gc::run_gc` takes a `progress` callback as its last argument, and `run_gc_observed` is gone. Pass `&mut |_, _, _| {}` for no progress.
- Open packed stores without scanning pack headers and speed up lookups across many local packs.
- Commands that read a few objects, such as `cat-file`, `log -n 1` and a no-op `fetch`, find local packs with far less CPU: a store of up to 40 packs probes its index files instead of loading every row, and a larger one builds its object routes in near-linear time and with fewer system calls per pack. Resolving a short hash no longer checksums every index.
- Fetch checks that each local pack is still current once, not at every read, while it checks that the fetched history is complete and while it verifies the signatures of that history, and it reads the type of an object and its payload head in one read. The full completeness check that an unsigned fetch makes on a large clone takes about half the CPU.
- **Breaking:** Reverse blame returns `BlameError::History` when its walk cannot read a commit or finds another object type. The error carries the object's id.
- **Breaking:** `StoreError`, `PackError`, `KitError`, `SyncError`, `PushError`, `SourceError`, `CloneInitError` and `libkit::config::ConfigError` are `#[non_exhaustive]`. Add a wildcard arm to an exhaustive `match` on them.
- **Breaking:** Damage in a local pack or its index is `StoreError::LocalPackDamaged { pack, reason }`, not `StoreError::Io` with kind `InvalidData`. Match the variant instead of the I/O kind. A failed read of a pack or index stays `StoreError::Io`.
- **Breaking:** `libkit::config::Config` has a new public `gc_auto` field. Build a `Config` from `Config::default()` instead of a struct literal.
- **Breaking:** `GcReport` and `UnpackReport` are `#[non_exhaustive]`. Build one with `Default::default()` and read its fields. `GcReport` also reports packed payload bytes, packs retired, leftovers and loose duplicates pruned, and damaged packs it kept.
- **Breaking:** The repository marker is exactly `bmt-v2\n`, `bmt-v2\n\0` or `bmt-v2\nP`. Kit refuses any other bytes, such as a legacy marker with trailing whitespace, with `IncompatibleRepoFormat`.
- `kit_sync::fanout::try_map_seq_or_par` ties the closure's argument to the lifetime of the slice, so its result may borrow from the items. Ordinary closures still compile.
- **Breaking:** `ObjectStore::remove_object` exists only in test builds and in builds with the `fault-injection` feature.
- A killed `kit fetch` or `kit clone` can leave a few `.kit.tmp.*` files under `.kit/objects/xx/`. `kit gc` removes them after its 14-day grace; the maintenance step after fetch does not sweep them.
- A push to a file or S3 remote that is run again after it failed no longer sends a pack of 8 MiB or more the remote already holds. It skips the pack only when the remote holds it at the pack's own length, with no retry on that check, so a short pack left under the key is sent again instead of getting a ref published over it. An ssh remote cannot give the stored length, and a remote that issues upload tickets is unchanged, so a push to either sends such a pack again. Packs below 8 MiB are unchanged, and a failed length check uploads the pack.

### Removed

- **Breaking:** Remove `libkit::transfer::pull_with_source` and `fetch_with_source`. Call `pull_with_options` or `fetch_with_options` with a `SyncOptions`.
- **Breaking:** Remove `libkit::transfer::push_branch_with_depth` and `push_branch_with_limits`. Call `push_branch_steps`, which takes the same depth and pack bound plus a `PushControl` and a step callback.

### Fixed

- The `url` dependency is 2.5.9, which fixes a stack overflow in `Url::origin()` on nested `blob:` URLs (RUSTSEC-2026-0592).
- `kit add` hashes the chunks of a large file on several threads on a host with more than 16 of them, where a full batch of 64 chunks stayed on one thread. `kit_core::worktree::STREAM_HASH_BATCH` is public.
- `kit restore Makefile` restores the top-level `Makefile` only, not also a `Makefile` in another directory that another pathspec selects.
- `kit restore <dir>` takes time in proportion to the number of files it restores, where it took the square of that number: 100,000 files used 70 s of CPU and now use about 5 s.
- A local pack cut short after its handle was cached is reported as `StoreError::LocalPackDamaged`, not as an `Io` error of kind `UnexpectedEof`.
- `kit switch -` now says the previous HEAD was pruned (by an older kit's gc) instead of failing on a missing object.
- Push records its verified data packs locally so the next fetch can skip them. Writing the record adds two flush calls to a push.
- Continue SSH transfers in a fresh session after 10,000 requests.
- Report tags that landed before a tag push failed.
- A clone interrupted after it made its branch, before it wrote the files, undoes the branch
  and `HEAD`, so running the same clone again resumes it.
- Fetch writes no cursor record when a local tag changes while it runs, so the next fetch
  restores a tag deleted meanwhile.
- `kit push --delete <remote> <name>` deletes a tag whose name is too long for a branch.
- Add `ObjectStore::sync_shards`, which makes the directory entries of object shards durable
  with one device flush.
- Fetch makes the objects a new tag reaches durable before it writes the tag, also when another
  process stored them and has not yet flushed them.
- Let checkout finish switching branches after the first Ctrl-C during a restore. A second Ctrl-C stops it immediately.
- Keep untracked restore temporary files out of status and add.
- Keep all symlinks intact when saving a trust catalog through a dangling chain.
- Reduce stderr writes when printing the commit summary.
- Resolve relative clone destinations once before restoring objects.
- Stage the new spelling and remove the old one when `add -A` sees a case-only rename.
- Check out committed case-only file renames on case-insensitive volumes.
- A plain push leases the tracking ref it checked, so a fetch during the push can no longer let it replace a remote head without `--force`.
- A gc during a push no longer prunes the tip of the tracking ref the push writes.
- Ctrl-C during the attestation phase of fetch or push exits 75 instead of reporting success.
- Refuse a push that would make a branch's pack chain longer than a fetch reads, instead of leaving a branch no new client can fetch.

## [0.9.0] - 2026-11-19

### Security

- Redact credentials, queries, fragments, and local paths from Git export attestations and close remaining import redaction gaps. Earlier envelopes retain their old values: remove affected `.kit/attestations/<commit>/<id>.dsse` files and clear the staging ref with `git --git-dir=.kit/git/<remote>/repo.git update-ref -d refs/kit/attestations` to prevent exports from carrying them forward. The next attested export replaces the mirror ref under its lease. This cannot erase old Git objects or copies others hold; rotate exposed credentials and coordinate history cleanup with the mirror host.

### Added

- Fetch publishes a remote tag once its closure is present and its name and signatures pass the
  configured checks. It uses the tag map when local objects are insufficient. Fetch refuses
  conflicting local tags, leaves existing tags in place, and retries refused tags next time.
  `FetchReport` adds `tags_fetched`, `tags_rejected`, `tag_warnings`, and `tag_listing_failed`.
  `SyncOptions` adds `tags`.
- `kit_core::ops::check_closure_present_above` takes a stop poll and a `Known` answer per
  object. `Known::Present` asserts that the whole closure is present, so the walker skips that
  object and its descendants. `Presence::Missing` reports a missing object or one marked
  `Known::Missing` because its closure is incomplete. Its path runs from that object to the root.
- Stable releases update the Homebrew formula after publishing, using the published release
  checksums and a tap write credential.
- Support capability-gated Connect attestation reads and atomic writes with upload reservations.
- Fetch, clone and pull portable attestations by default, with opt-out and explicit refetch controls.
- Add `libkit::transfer::fetch_with_options` and `pull_with_options` for explicit attestation controls.
- Read nested `.gitignore` and `.kitignore` files, `.kit/info/exclude`, and the default global Git ignore file.
- Trust extra CA certificates for S3 HTTPS endpoints through `KIT_SSL_CA_FILE`.
- Complete local branch, remote, and tag names in bash, zsh, and fish.
- Return to the previous branch or detached HEAD with `switch -`, `checkout -`, or `@{-1}`.
- Accept `stash push -u` and `--include-untracked`; refuse existing untracked destinations before restoring files.
- Anchor leading-slash sparse patterns at the worktree root and descend into matching directories.
- Save selected file or directory paths with `stash push [--] <path>...`, preserving other
  worktree and staged changes.
- Attestation pack codecs and synchronization record formats, with decoded-work limits of 64 MiB per pack and 512 MiB per fetch.
- Gc skips and reports attested subjects with missing objects or incomplete closures, sharing history scans across roots.
- Progress with counts, bytes, rate and known-total ETA, plus `KIT_PROGRESS=json`.
- Additive observer hooks: `Observer::concurrent` defaults to no concurrent delivery; thread-safe observers can receive live download and hashing events. `SyncEvent` adds download, closure, signature, restore and push planning progress; `add::Event` adds hashed bytes. `restore_tree_to_worktree_progress` and `run_gc_observed` report local work; `check_closure_present_observed` reports completed objects.
- Packs on disk in `kit-core`. `PackWriter::spool` builds a pack in an
  unnamed file and `finish_spool` seals it, hashing it once for both the
  trailer and the key. `PackSpool` takes a downloaded pack as it arrives and
  checks its length, key and trailer in one pass. Only it makes the
  `VerifiedPack` that `PackReader::read_verified` unpacks one window at a
  time, with memory bounded by constants rather than by the pack's length
  (SPEC-PACKFILE §11.1). The constants `PACK_ENTRY_READ_COST`, `RESIDENT_ENTRY_MAX`, `UNPACK_MEMORY_CAP`,
  `STAGE_WINDOW_BYTES`, `MAX_FRAME_PAYLOAD`, `MAX_RAW_FRAME_PAYLOAD` and
  `SPOOL_BUFFER` name its bounds. `transfer::DeltaSpool` keeps a push's
  delta streams in a file and encodes each pair of target and base once
  across plans.
- Transfer bodies in `kit-core`: the `PackBody` and `PackSink` traits,
  `SliceBody`, `MemorySink`, `read_body`, `write_body` and
  `saturating_usize`; `SpooledPack` is a `PackBody` and `PackSpool` a
  `PackSink`. `CountingWriter` sizes a pack without keeping it.
  `ObjectStore::spool_dir`, `pack::sweep_spool_dir`,
  `transfer::MAX_PACKLIST_NODE_BYTES` and `delta::max_encoded_len`. The
  `fault-injection` feature (`kit_core::fault`) fails writes for tests.
- `kit push --tags` and `kit push <remote> <tag>` push tags, each with its
  tag map `refs/kit/tagmap/<t>` (SPEC-TRANSPORT §7.2). A tag map grafts on
  the nearest branch the remote holds, and the tags that share it upload
  once. `--force` and `--force-with-lease` both allow replacing a remote tag and
  compare against the value read from the remote. The old value stays fetchable.
  An unsigned annotated tag is refused. In
  kit-sync, `PushTarget::Tags` and `PushReport::tags`; in kit-core,
  `transfer::plan_pack_tips`, `packmap::ChainState::Graft` and
  `protocol::RefListing`; in libkit, `transfer::push_tags_with_source` and
  `push::resolve_push_name`.
- `kit push --delete <remote> <branch>|<tag>` deletes a remote branch with
  its packmap, or a tag with its tag map, each under `Match`, the head first
  (SPEC-TRANSPORT §7.3). A branch's lease is its tracking ref, which goes
  too. It works over file, ssh and Connect; S3 refuses every delete before
  any write. `kit serve` deletes on an `UpdateRef` with an empty `new_id`
  under `MATCH`; a `kit serve` that predates deletes refuses with
  "new_id must be 32 bytes", which the client surfaces. In kit-core, the
  required `Transport::delete_ref`, the default `Transport::delete_refs` and
  `TransportError::Unsupported`; in kit-sync, `RemoteSource::delete_refs`,
  `PushTarget::Delete`, `DeleteTarget`, `DeletedRef`, `DeleteError`,
  `PushReport::deleted` and `SourceError::Unsupported`; in libkit,
  `transfer::push_delete_with_source`; in kit-transport-file,
  `FileTransport::delete_ref_if`.
- `kit_core::transfer::packlist_node_bound`, the most bytes a packlist node
  that lists a given number of packs can take. kit-client sizes the node of
  a plan with it, where it restated the node layout.
- `kit_core::worktree::build_tree_from_index_against` builds the index tree
  and opens only the staged objects that differ from a base tree.
  `kit_sync::worktree::ensure_restore_safe_from` checks a restore that leaves
  the entries of a base tree alone without opening their objects.

### Changed

- Reduce full device flushes during batched object writes on macOS and iOS.
- Skip rename content reads in status when there are no staged deletions.
- Compact the applied-pack cache from 1 million digests to 900,000 per remote.
- Keep up to 32 sparse witnesses per repository within a 512 MiB cache budget.
- Read loose chunk headers into a fixed buffer and check remote snapshot membership without repeated searches.
- Attestation readers ignore unrecognized Statement fields. New validity rules require a new predicate URI.
- Reconnect between packs when a push over SSH reaches the session byte limit.
- **Breaking:** Chunked blob manifests reject unknown profile IDs at or above `0x8000_0000`, including in empty manifests. Handle `KitError::UnknownChunkerProfile` in exhaustive matches. Supported manifests keep their object IDs.
- Reduce memory use in status and diff on worktrees with many modified files. Rereads fail if a file no longer contains the captured bytes.
- Use one metadata lookup per file during the `add .` scan.
- Stop `reflog -n` after the requested entries without reading older ancestors.
- **Breaking:** `cat-file --batch` streams blob content with bounded memory. An
  unreadable chunk can leave a partial record on stdout.
- Probe reachable object types concurrently during garbage collection.
- Bound fetched attestations per remote to 100,000 envelopes and 512 MiB.
- Stop empty attestation directories from keeping otherwise unreachable commits alive.
- Stop push planning at the remote head for short linear advances.
- Skip unrelated ignored directories during restore checks.
- Avoid loading unrelated verified-tip records during unchanged fetches.
- Retry skipped attestations when their subjects arrive locally.
- Cache broken attestation heads, bound node bytes, and walk only new nodes.
- Compact attestation logs atomically while preserving concurrent appends and refused writes.
- Skip the mirror warning for the sanitized `local` placeholder.
- Defer compressed attestations when decoding support is unavailable.
- **Breaking:** The attestation cache resets once for v2 records. Update complete literals and
  patterns for the hidden public `kit_sync::attestation_records::Record`, which now has
  a `pending` field for missing subjects.
- Clear obsolete pending attestation packs after log removal or compaction.
- Publish locally authored attestations with `kit push --attestations` or
  `push.attestations = true`. Publication is permanent. If the batch preflight finds that
  an append would exceed the 4,096-pack compaction threshold, an append-only (`u`) grant stops
  publication at that batch and warns. Compaction requires `f`. The warning leaves earlier
  batches and successful code publication intact.
- **Breaking:** `kit-core` lowers `MAX_TAG_NAME_BYTES` from 502 to 496. New and transferred tags
  allow up to 29 segments so their tag map refs fit. Fetch warns and skips tags past either
  limit. Existing local tags past the limits remain readable, writable, and deletable.
- **Breaking:** `kit-sync` requires `RemoteSource::list_refs(prefix)`. Return prefix-stripped
  names sorted by name.
- **Breaking:** `kit-sync` adds `tags`, `tag_digest`, `attestations`, and `attestmap_head` to
  the hidden public `CursorRecord`. Update complete struct literals and patterns. Fetch uses
  `kit-fetch-cursor-v3` and discards older cursor records, so the next fetch lists the remote
  again.
- **Breaking:** `libkit` adds a `tags: bool` argument to `fetch_with_source` and
  `pull_with_source`. They return `FetchReport` and `PullReport`, respectively. `fetch_all`,
  `pull_all`, and `pull_all_with` fetch tags and return reports. Read
  `FetchReport::branches_fetched` for the branch count. Check `tags_incomplete()` even on
  success, using `PullReport::fetch` for pulls.
- **Breaking:** `kit-core` adds `UnpackReport::signed` for stored commits, remixes, and tags.
  Update complete literals and patterns. File-backed reads leave `stored` empty.
- **Breaking:** `kit-core` makes `PreparedDelta::incoming` and `PackFill::of` generic over the
  output type of the pack writer. Specify the type when taking either as a function item
  without enough context to infer it.
- **Breaking:** `kit-core` changes `PlannedDelta::stream` from `Vec<u8>` to `DeltaBytes`. Use
  `bytes()` or `into_vec()` and handle I/O errors.
- **Breaking:** `kit-core` consolidates `Transport` pack and blob transfers, removing the
  `*_via_ref` and `*_streaming` methods. Use `upload_pack` and `download_pack` with optional ref
  hints and a `PackBody` or `PackSink`, respectively. The caller verifies the downloaded bytes
  against the requested key. `upload_blob` and `download_blob` take optional ref hints. Blob
  downloads return `Vec<u8>` and take a `u64` byte limit. `pack_exists` takes an `Option<&str>` hint.
- **Breaking:** `kit-core` removes `protocol::PackChunk`. Use a `PackBody` or `PackSink` for
  pack transfers.
- **Breaking:** `kit-core` removes `protocol::PACK_BODY_LIMIT_USIZE`. Convert `PACK_BODY_LIMIT`
  explicitly if you need a `usize`.
- **Breaking:** `kit-sync` drops the `_via_ref` suffix from `RemoteSource::download_blob`,
  `download_pack`, `upload_pack`, and `upload_blob`. Keep the full ref hint. Use a `PackSink`
  for pack downloads and a `PackBody` for pack uploads. Blob downloads still return `Vec<u8>`.
- **Breaking:** `kit-client` takes `&dyn PackBody` in `Client::upload_pack` and `upload_part`.
  `Client::download_pack` takes a `PackSink` and returns `Reply<u64>`. For streamed RPC
  downloads, the caller or its sink must verify the bytes against the requested pack key before
  using them.
- **Breaking:** `kit-client` changes `HttpTransport::fetch_pack_location` to write to a
  `PackSink` with a `u64` byte limit and return `Result<(), _>`.
- **Breaking:** `kit-sync` changes `ClientSource::download_pack_unhinted` to write to a
  `PackSink`. Verify the pack key before using those bytes. `upload_pack_unhinted` takes a
  `PackBody`.
- **Breaking:** `kit-transport-s3` removes multipart upload, its `test-small-multipart-caps`
  feature, and the associated `S3_SINGLE_PUT_MAX` and `MULTIPART_PART_SIZE` constants. Pack
  uploads use a single PUT.
- **Breaking:** `kit-core` requires `Transport::delete_ref(name, expected)`. Implement a
  conditional delete or return `TransportError::Unsupported`.
- **Breaking:** `kit-sync` removes `Copy` from `PushReport` because it holds per-tag results.
  Borrow or clone the report.
- **Breaking:** `kit-core` removes `merkle::build_chunks_range_proof`. Use
  `build_chunks_multi_proof` over the same chunk positions.
- **Breaking:** `kit-core` moves `pack::serialized_limit` to `protocol::max_pack_bytes`.
- **Breaking:** `kit-core` changes `PackFill::seals_before` to take a resolved `u64` limit.
  Resolve the advertised `Option<u64>` with `protocol::max_pack_bytes`.
- **Breaking:** `kit-core` adds a fifth argument to `pack::rewrite_excluding`. Pass the largest
  pack it may write, or `protocol::PACK_BODY_LIMIT` for the previous limit.
- **Breaking:** `kit-core` changes `ReadLimit::BodyLimit` to `BodyLimit(u64)`. Pass the byte
  limit at construction and update patterns.
- **Breaking:** `kit-core` removes the shallow argument from `PushWalk::run` and `run_one`. The
  new `run_tips` also takes no shallow argument.
- **Breaking:** `kit-sync` removes `PushControl::shallow`. Push skips **.kit/shallow**.
- **Breaking:** `libkit` adds `fetch_attestations` and `push_attestations` strings to `Config`.
  Update complete literals and patterns.
- **Breaking:** `libkit` adds `attestations` and `remote_url` to `PushSettings`. Fill both
  fields or use `Default` for the unset values.
- **Breaking:** `libkit` adds `attestations_pushed` to `Pushed`. Update complete literals and
  patterns.
- **Breaking:** `kit-rpc` adds `ticket_ids` (protobuf field 6) to `UpdateRefRequest` and
  `UpdateRefRequestView`. Update complete Rust literals.
- **Breaking:** `kit-rpc` adds `supports_attestations` (protobuf field 23) to
  `GetServerInfoResponse` and `GetServerInfoResponseView`. Update complete Rust literals.
- **Breaking:** `kit-core` raises `MAX_INDEX_BYTES` from 64 MiB to 256 MiB. Older versions
  refuse indexes above 64 MiB.
- **Breaking:** `kit-sync` changes `DEFAULT_TRANSFER_TIMEOUT` from five minutes to one minute of
  inactivity.
- **Breaking:** `kit-transport-connect` changes `PACK_TRANSFER_TIMEOUT` from 300 seconds to 60
  seconds of inactivity, using the `kit-sync` default.
- **Breaking:** Stash snapshots now require a scope marker. Apply or pop any existing stash
  with kit 0.8.1 before upgrading. In 0.9.0, `stash apply` and `stash pop` refuse old
  stashes with `stash manifest format is invalid`.
- **Breaking:** `verify-attest` succeeds when at least one bound envelope has a trusted
  signature. Use `--predicate-type` to limit the match to one predicate type. Untrusted
  envelopes still appear in the report.
- **Breaking:** On Unix, `add` refuses filenames with literal backslashes. Nested and
  global ignore rules can also change which files `add` stages.
- **Breaking:** Full disk errors from `add` and `checkout` report the disk problem and exit
  with status 74. Status 73 still reports an existing branch.
- **Breaking:** On case-insensitive filesystems, restore refuses aliases and case-only renames
  before writing tracked files.
- **Breaking:** `kit_bin::signal::install()` requires `kit_bin::signal::enable()`. The binary
  opts in before dispatch. Embedded dispatch preserves the host's handlers unless the host opts
  in. Embedders own cancellation.
- **Breaking:** Fetch stops checking object closure at verified tips. To repair missing objects,
  run `kit closure verify <ref> --history`, then `kit fetch` for the affected remote. The next fetch
  downloads that remote's pack chain again.
- **Breaking:** Status, commit, plain checkout, cached diff, clean merge, revert, and pull
  recovery can skip reading objects for unchanged HEAD entries.
  Use `kit closure verify` to check for missing objects in those entries.
- **Breaking:** Write grants reject patterns under `refs/kit/tagmap/` and require an exact
  `refs/kit/attestmap` scope for attestation writes. In that scope, `u` permits appends and `f`
  permits rewrites and compaction.
- **Breaking:** Even an up-to-date branch push reads the remote head. An ordinary push recreates
  a deleted remote branch. `--force-with-lease` checks the tracking lease when a single-branch
  push updates the ref. `push --all` uses its ordinary rules even with that flag.
- **Breaking:** Clone, fetch, and pull take tags by default. Use `--tags` to request them
  explicitly or `--no-tags` to opt out. A tag refusal or listing failure exits with status 1 and
  can leave branches and other tags published. JSON output can report `ok: false` alongside ref
  updates.
- **Breaking:** `kit-sync` requires a full branch or tag ref in `packmap::walk_pack_chain` and
  `resolve_pack_chain`. Pass `refs/heads/<branch>` or `refs/tags/<tag>`.
- **Breaking:** Update exhaustive matches for `kit-core`'s `PackError` variants `Io`,
  `KeyMismatch`, and `CompressionUnavailable`. Without `pack-zstd`, compressed entries return
  `CompressionUnavailable` where they returned `ZstdDecompress`.
- **Breaking:** Update exhaustive matches for `kit-core`'s `ChainState::Graft`,
  `StashError::PathspecNoMatch`, and `RestoreError::{NestedRepository, UnsweptPath}`.
- **Breaking:** The implicit discriminants of `kit_attest::GrantError`,
  `kit_transport_connect::GrantCondition`, `kit_sync::SyncEvent`, and `libkit::add::Event`
  have changed. Use named variants or explicit application-defined codes.
- **Breaking:** Update exhaustive matches for `kit-sync`'s `PushError::NoSuchTag`,
  `PushError::Delete`, and `SourceError::Unsupported`.
- **Breaking:** `kit push <remote> <name>` refuses a bare name shared by a branch and a
  tag. Use `refs/heads/<name>` or `refs/tags/<name>` to select one.
- Outside a cursor hit, a fetch that takes tags lists `refs/tags/`. It also lists
  `refs/kit/tagmap/` when it needs a tag's pack chain.
- Verified blob reads reuse the read buffer for the payload. Reassembling a chunked blob
  reserves its full output size once.
- `add` refuses an index above its byte limit before hashing files or writing
  objects; the error names the limit and file count.
- A pack transfer over Connect or S3 fails after 60 s with no data moving,
  not after a total time (300 s over Connect), and is retried like a lost
  connection; a slow link that keeps moving now finishes a large pack.
  `kit-client` reports such a stall as `FailureKind::Stalled`.
- **Breaking:** `kit clone` into an unfinished clone of the same remote resumes it,
  keeping the packs it already has and checking everything again; any other
  existing destination is still refused. `kit_sync::init_clone_dir` returns
  such a clone where it returned `AlreadyInitialized`.
- `RemoteSource` adds `inspection_max_objects` and `ref_listing`. A ticketed Connect advance can
  pair a tag with its tag map. A grant on the tag covers its map, and a repair that leaves the
  tag unchanged needs `c` permission.
- Fetch and push stream object packs through unnamed files in **.kit/tmp/**. Fetch unpacks one
  window at a time. Push keeps delta streams in a file. Memory and file transports copy in 1 MiB
  chunks (SPEC-TRANSPORT §1.1).
- The ssh and S3 transports stream packs both ways. ssh reads each 800 KiB
  chunk of an upload from the pack's body as it sends it (SPEC-TRANSPORT
  §4.2). S3 hashes the body once for the SigV4 payload hash, then sends it
  in one sized `PUT`, and writes a `200` answer's body to the sink as it
  arrives (§6.7). A retry reads the body again from offset 0. A body over
  `PACK_BODY_LIMIT` is refused with `PayloadTooLarge` before it is read;
  S3 used to answer `ServerError { status: 413 }`. A push and a fetch of a pack of about 1 GiB each hold
  under 96 MiB of heap over ssh and S3 as well.
- Connect streams packs both ways. An upload resumes with the parts that lack receipts. A failed
  or invalid download location falls back to the RPC. A sink failure ends the download without
  fallback or retry.
- Connect bounds streamed error responses to 1 MiB and streamed download frames to 4 MiB.
- **Breaking:** A full disk ends a fetch or push as `SyncError::Io`, which is not retried;
  a sink that failed refuses every later attempt (`PackSink::failed`).
  `SyncError` maps `PackError::Io` and `PackError::Store(StoreError::Io)`
  to `SyncError::Io`, and a push maps a store or delta-spool I/O error the
  same way.
- The signature check after an unpack reads only the commits, remixes and
  tags the pack stored, in runs whose objects stay within 256 MiB.
- Delta encoders of a push start in runs whose memory stays within 256 MiB.
- Fetch, push and gc remove spool files left in `.kit/tmp/` when they
  start.
- A zstd frame in a pack writer keeps only its bytes, not the compressor's
  worst-case reservation.
- A pack writer refuses a frame over `MAX_FRAME_PAYLOAD` (SPEC-PACKFILE §5).
  No kit writer made one.
- `PackWriter` takes its output as a type parameter, `Vec<u8>` by default. A push seals each
  pack with one BLAKE3 pass using `PackWriter::finish_with_key`.
- On Linux, a clone or an add of many small files flushes them faster: objects
  of at most 16 KiB, header included, are flushed by up to 256 threads instead
  of 64, and a batch of them is renamed into place on a pool. Each file still
  gets its own `fdatasync` before its rename. A large object never grows the
  pool past 64 threads, a batch of only large objects renames them on one
  thread, and other platforms are unchanged.
- A restore and a pull recovery run one safety check in kit-sync, where
  each had its own. Recovery keeps its refusal texts and its stricter
  rules: the index, never seeded from HEAD, must equal the tree from before
  the pull or the target as a whole, and an untracked directory no ignore
  rule matches is refused whatever it holds. It now takes an ignored path in
  a directory the target deletes, as a pull does: the sweep keeps it.
- A clean restore with a base checks the directories it will skip as
  unchanged before it sweeps or writes anything, and refuses with the new
  `RestoreError::UnsweptPath` when one holds an untracked path the sweep
  would remove, where it trusted its caller's check.
- A push reads and compresses a batch of large objects on all cores, as it
  does a batch of many small ones. A batch is still at most 64 MiB.
- Ctrl-C and SIGTERM stop a local command such as `add`, `checkout` or
  `gc` at once; they ran to the end. A second Ctrl-C stops `push`, `pull`,
  `fetch`, `clone`, `log`, `merge`, `rebase` and the other commands that
  stop at a checkpoint or finish a multi-step operation. `checkout` and
  `reset --hard` now write the files before HEAD and the index, as git
  does, so a stopped one leaves them where they were; the next restore
  that writes into a directory removes the temp files it left there.
- `kit gc` checks the chunks of large files 32 at a time, so its mark no
  longer waits on a cold disk for one chunk after another.
- **Breaking:** `kit commit` and `kit tag -a` exit with status 64 when they need an editor,
  stdin is not a terminal, and no editor is configured. `kit rebase -i` applies that terminal
  check before looking for commits to edit. Set `GIT_EDITOR`, `VISUAL`, or `EDITOR` to use an
  editor without a terminal.
- Plain checkout still checks objects for files it writes, overwrites, or removes. Full restores
  such as `checkout -f` and `reset --hard` still open every object they restore.

### Fixed

- Skip Git bridge and Git import attestations with private locators before uploading attestation packs.
- Honor case-insensitive values for `fetch.attestations` and `push.attestations`.
- Keep branches cloneable when a push recreates them during deletion, and repair a missing packmap when pushing the same tip again.
- **Breaking:** Reject attestation envelopes with unescaped control characters in JSON key IDs or payload types, including previously stored envelopes.
- Hash worktree cache misses across directories in one shared thread pool.
- Stop limited history at merge frontiers and closed ranges at their excluded endpoint.
- Keep native path components in ignore checks.
- Retire synchronization caches when remote configuration changes.
- Stop automated bisect when another command changes the session, preserving its state and worktree.
- **Breaking:** Editor selection checks `VISUAL` before `EDITOR`. `GIT_EDITOR` still takes
  precedence.
- Include the received size and limit in oversized Connect frame errors.
- Preserve early S3 upload refusals and report their error codes without retrying; keep retrying timeouts and throttling.
- Resume unfinished clones that already fetched tags, validating those tags again.
- Find generated protocol output through Cargo when the build directory is configured.
- `kit pull --rebase` and `kit pull --no-ff` verify the history of the tracking
  tip before changing the worktree, index or HEAD, including a tip left by an
  opt-out fetch for a branch the remote no longer lists.
- Pull and clean restore accept untracked files inside nested repositories they
  preserve, while still refusing paths they would overwrite or remove.
- Forced checkout, hard reset and stash save refuse repository conflicts before
  changing files, the index or HEAD, and explain how to resolve the conflict.
- Sparse checkout preserves untracked files outside its selected paths, including
  files beneath directories that contain selected descendants.
- A restore no longer removes a nested repository, which is a `.kit` or
  `.git` entry of any type (a `.git` file included) and the directory that
  holds it. The clean sweep leaves an untracked directory that holds one
  whole, as `git clean -d` does: `kit sparse-checkout` removed the files
  beside its `.git`, and `restore_tree` removed all of it. A pull or a
  checkout that writes a tracked file over a directory with one in it, at
  any depth, used to remove the directory; its safety check now refuses
  first with its untracked-overwrite text, naming the `.kit` or `.git`
  entry or the untracked directory that holds it. A restore without that check refuses with the new
  `RestoreError::NestedRepository`. kit-core's new
  `ops::restore::nested_repository` finds the entry.
- The S3 transport no longer reads an error answer's body. A missing ref's
  `404` from a store that names the key, request and host in its error
  document (MinIO does, in about 350 bytes) failed `read_ref` with
  `PayloadTooLarge`, so a push to a new S3 remote failed.

## [0.8.1] - 2026-11-15

### Security

- A fetch that verifies signatures now checks every commit, remix and tag in
  the history of each tip before it publishes the remote-tracking ref, down to
  a tip an earlier signed fetch verified, not only the objects of the packs
  that fetch applied. Before, a remote could have a ref published over an
  unsigned commit that was already in the local store, by re-pointing the
  branch at it with a pack chain that did not carry it. The commit could be one
  a refused pack left behind, one another remote wrote, or one an earlier fetch
  with `--no-verify-signatures` applied. `clone`, `fetch` and `pull` now refuse
  it with `SyncError::UnsignedOrInvalidObject`. A fast-forward `pull` that
  verifies also checks the history of the tip it moves the branch to, so a
  tracking ref its fetch did not publish is checked too. `pull --rebase` and
  `pull --no-ff` do not: they rebase or merge onto the tracking ref as the
  fetch left it. Each signed fetch records the tip it
  published in `.kit/applied-packs/.verified/`, a disposable cache like the
  cursor and checkpoint records, and later walks stop there, so a fetch of one
  new commit verifies about one commit. A tip an opt-out fetch published is no
  stopping point. If an earlier `--no-verify-signatures` fetch let an unsigned
  commit into a branch, every later fetch or pull of that branch needs
  `--no-verify-signatures` too. Before, only that one fetch did. An unchanged
  cursor no longer lets a signed fetch skip a tracking ref no signed fetch
  recorded. The walk follows parents and tag targets only and has the closure
  check's 10,000,000-object cap.
- After the upgrade, the first signed fetch walks the whole history of each
  branch once, which can take a while on a large repository. Later fetches
  check only the new commits.

### Added

- `kit push <remote> <branch>` pushes the local branch `<branch>` under its
  own name, as `kit push <remote> <branch>:<branch>` does. The branch need not
  be the current one. Like any refspec push, it records an upstream only with
  `-u`. `libkit::push::parse_refspec` accepts a lone branch the same way; it
  returned an error for it before.

### Changed

- The error for a repository in the `bmt-v1` format, and for any other
  unreadable `.kit/format`, now says how to move a 0.7.3 repository: run
  `kit git export` with kit 0.7.3, then `kit git import` with this kit, or
  commit a checkout into a new `kit init` repository.
- The top-level `kit help`, `docs/CLI.md`, `man/kit.1` and the shell
  completions list flags that `--help` already showed: `checkout -f`, the
  `kit branch` options, `init -q`, `add -n`, the `log` display flags,
  `rev-list -n` and ranges, `show-ref <pattern>`, `commit --allow-empty`,
  `pull --rebase` and `--no-ff`, `fetch --prune`, `push <remote> <src>:<dst>`,
  `rebase --onto` and `--skip`, `stash push` and `rev-parse --verify`.
- The `gc` error for a manifest chunk that is not a blob now reads `chunk
  <id> of manifest <id> is not a blob (fail closed)`. It said `not a blob or
  delta`, but gc refuses a delta there too.
- The push plan and the closure check of a fetch read the head of up to 32
  chunks at a time, not one after another, so they no longer wait on the disk
  once per chunk. A refused chunk is reported as before: the first one in the
  manifest.
- A signed release tag now publishes the workspace crates to crates.io from
  the release workflow, through trusted publishing, as it already publishes
  the npm package. The GitHub Release waits for a dry-run build of the crates,
  so a crate that fails to build stops the GitHub Release and the npm and
  crates.io publishes.

### Fixed

- A push plan checks each chunk of a new manifest against the span that the
  manifest gives it, also when the plan sent the chunk for another manifest
  or the manifest it replaces lists it with a different span length. A
  manifest that every fetch refuses is no longer pushed to a remote that
  checks nothing.
- A clone, pull or checkout waits out the racy window (usually under 15 ms)
  before it writes the index, so the first `kit status` afterwards does not
  hash the files it just wrote again, on a file system with sub-second
  timestamps. The first `status` after a clone of a 16 GiB file took 14 s, and
  97 s or more with a cold page cache, when the index landed within 10 ms of
  the newest file.
- `kit gc` names the linked worktree whose state it cannot read when it
  refuses to run. `docs/CLI.md` no longer says that gc refuses to run while a
  linked worktree exists. gc runs and keeps what every tree reaches.

## [0.8.0] - 2026-11-14

kit 0.8.0 changes the repository format. A chunked file's id now commits the
byte span of each chunk, so `.kit/format` is `bmt-v2`. kit 0.8.0 refuses every
repository written by 0.7.3 or earlier (`bmt-v1`), even one with no chunked
file, and there is no in-place migration. To move a repository, export it to
git with kit 0.7.3 (`kit git export <dest>`) and then run `kit git import`
with 0.8.0. You can also commit a checkout into a new repository made with
`kit init`. Rebuild every remote the same way before 0.8.0 clients fetch from
it. Commits and tags that reach a chunked file get new ids, so their old
signatures do not carry over. Disclosure bundles, span containers, proof
bundles and import attestations made by earlier versions no longer verify.
Public Rust APIs that changed are marked **Breaking** below.

### Security

- The `kit+file://` transport opens its repository lock file, and the new
  stripe lock files, without following a link. A link planted at a lock path
  fails the write and leaves its target as it was. The repository lock was
  opened through a link before.
- File-transport writes never follow or truncate an existing temporary file,
  and do not leave one behind. A write creates its temporary file exclusively
  and takes the next name when one is taken, so a link planted at a temporary
  name can no longer redirect a push to another file. A write that fails
  after it created the temporary file removes it.
- The closure verifier now checks that the objects fit together as a
  checkout. A tree entry of mode `Tree` must name a tree. An entry of mode
  `Blob`, `Executable` or `Symlink` must name a blob or a chunked blob. A
  chunk must name a blob. The chunk lengths of a chunked blob must add up to
  its `total_size`, and in a fixed-size layout each chunk must hold the
  length the layout requires. A mismatch is `corrupt`. Before, a set with such objects
  was complete. Bytes that decode to no object are now `unreferenced`
  instead of `corrupt`, so an extra object that does not decode no longer
  makes a map-based or pack-based verdict incomplete.
- The closure verifier now also checks the type of the tree of a commit or a
  remix, which must be a tree, and of the target of a tag, which must have the
  type that the tag records. A mismatch is `corrupt`.
- Disclosure verification now checks that an `Object` payload has the type
  that the mode of the final step names: a tree for mode `Tree`, a blob or a
  chunked blob for every other mode. Before, a step of mode `Blob` could name
  a tree and return that tree's bytes under a path that reports a blob.
  `verify::VerifyError` has a `PayloadTypeMismatch` variant.
- Disclosure verification now rejects a `Chunk` or `Range` payload when the
  final step has mode `Tree`, or when there is no step. Both payloads are blob
  data, so the final step must name a blob, an executable or a symlink.

### Added

- `find_merge_base_strict` and `is_ancestor_strict` in kit-core read every
  commit they walk. On a healthy store they give the answers of
  `find_merge_base` and `is_ancestor`; where a commit is missing, corrupt
  or not a commit they fail with an `AncestorError` that names it, and a
  walk that would read more than 1,000,000 commits on either side fails
  with an error that names the limit. `find_merge_base` and `is_ancestor`
  keep ending a path at a missing object, for push and its shallow
  boundaries.
- `Transport::supports_serialized_advance` and
  `RemoteSource::supports_serialized_advance`: whether a two-ref advance is
  serialized for writers. Both default to the atomic-advance capability.
- Transports can offer a repository cursor, an opaque value that changes
  whenever a ref changes (SPEC-TRANSPORT §1.2). A fetch whose remote cursor
  equals the one its last complete fetch saw, with its remote-tracking refs
  and their tip objects as that fetch left them, makes no other request.
  `FetchReport::remote_unchanged` reports it. A fetch writes its record only
  when each ref it published still holds its tip. `Transport::repo_cursor` and
  `RemoteSource::repo_cursor` return an optional `RepoCursor` of at most
  `REPO_CURSOR_MAX_LEN` (64) bytes, and both return `Ok(None)` by default. The memory
  transport offers a cursor. The file transport offers one on Linux: it keeps a write count in
  each stripe lock file and also reads the times of the ref directories, so
  that a write by kit 0.7.3 or earlier, which keeps no count, changes the
  cursor too (SPEC-REFS §5.1.2). It offers none while a ref directory was
  modified in the last 2 s. On one ext4 disk, a fetch of an unchanged
  `kit+file://` remote with 10,000 branches takes one request and about
  23 ms; it took 20,001 requests before. The SSH transport offers the cursor
  of the repository that `kit serve` serves, through a new `ReadRepoCursor`
  request (SPEC-TRANSPORT §4.2.2). A fetch of an unchanged `kit+ssh://`
  remote takes that one request, and the 4,999-branch limit of a session does
  not apply to it. A client that talks to an older server, and an older client
  that talks to this server, work as before. The Connect transport
  offers no cursor, and neither does the file transport, or `kit serve` over
  it, on other systems: a fetch there works as before.
- The S3 transport offers a repository cursor (SPEC-TRANSPORT §6.8). It is a
  digest of the key, `ETag` and `LastModified` of every object under `refs/`,
  read from the listing alone, so it needs no new object and no change to a
  writer. A fetch of an unchanged `kit+s3://` remote takes one request for up
  to 1,000 refs, and one more for each further 1,000. It took one listing and
  one read per ref, and a packmap read per branch, before. A store that
  returns no `ETag` or `LastModified` offers no cursor, and the fetch works as
  before.
- FastCDC v2 (SPEC-FASTCDC §11, draft): spread masks at normalization
  level 2 over the v1 gear table and sizes. A v2 manifest carries
  `chunk_size = 0x8000_0002`. kit-core exposes it through
  `Chunker::FastCdcV2`, `store_file_object_with` and
  `chunked_blob_from_bytes_with`. No writer uses it by default, so
  existing repositories read and write byte-identically. The git bridge
  refuses v2 manifests.
- `kit_core::store::ObjectStore::prune_guard` returns a `PruneGuard`. While
  one is alive, `kit gc` deletes no object of the store at any grace period.
  It holds a shared lock on the `format` file, which a process that dies
  releases. It relies on a local filesystem.
- `SyncEvent::WaitingForRepoLock`, sent once for each time a fetch waits for
  the repository lock to publish a branch's ref. `kit` prints a line for it.
- `AppliedPacks::record_applied` records a pack and appends its digest to the
  on-disk record at once.
- `kit gc` removes the temp files that a dead writer left in the object
  directories (`.<name>.tmp.*` and `.kit.tmp.*`) once they are older than the
  grace window. It deletes each one under the same exclusive lock as an
  object, so a running fetch keeps its files. `GcReport::temp_files_pruned`
  counts them, and `bytes_reclaimed` includes their bytes. `kit gc` prints
  ` and N temp file(s)` after the object count when it removed some.
- `SyncOptions::lock_wait` (`with_lock_wait`) bounds the total waiting time
  of one clone, fetch or pull for `worktree.lock`, summed over every wait of
  the call. Work between two waits is not charged. The default, `None`, waits
  as long as it takes at each publish of a fetch, and a pull's final update
  keeps its 5 second wait. With `Some`, every wait draws from the one limit,
  the pull's final update included, which has no separate 5 second wait.
  `Some(Duration::MAX)` waits with no bound. When the limit is reached, the
  call fails with `SyncError::RepoLock` and publishes nothing more, and the
  next call resumes from the packs already applied. `kit` keeps the default.
- `kit_core::repo_lock::is_served` tells whether a server process is alive
  against a repository. `kit-sync` and `libkit` both use it.
- `kit_core::store::HashOnlySink` hashes the objects put into it and keeps
  none. It counts the objects and the bytes.
- `kit worktree move [-f] <path> <new-path>`, `lock [--reason <text>] <path>`
  (it refuses a reason over 1,024 bytes or with a control character),
  `unlock <path>` and `repair [<path>...]`. A locked tree is refused by
  `remove` and `move` unless `-f` is given twice, and `prune` keeps it.
  `worktree list` shows the lock. A locked tree has an optional `locked` file
  in its state directory. No existing file changes.
- `kit stash push [-m <message>]` is another name for `kit stash save`.
- `kit pull --no-ff` fetches, then merges the fetched branch and always writes
  a merge commit, even when a fast-forward is possible. A conflict leaves the
  state of `merge`. It does not combine with `--all` or `--rebase`.
  `libkit::merge::Request` has a `no_ff` field.
- `kit pull --rebase` fetches with the usual signature checks, then replays
  the current branch onto the fetched branch through the code of `rebase`. A
  conflict leaves the state of `rebase`, and `--continue`, `--skip` and
  `--abort` finish it. It does not combine with `--all`.
- `kit rebase --onto <newbase> <upstream> [<branch>]` replays the commits of
  `<upstream>..<branch>` onto `<newbase>`. `<branch>` is a local branch and
  defaults to the current branch. `--continue`, `--skip` and `--abort` work
  after a conflict. The replayed commits are signed as in any rebase.
  `libkit::rebase::Request` has `upstream` and `branch` fields, and
  `libkit::rebase::Error::NoSuchBranch` reports a missing branch.
- `log --graph` draws the commit graph in the left margin with `*`, `|`, `/`
  and `\`, for the default and the `--oneline` format. It draws an edge only
  to a parent that the output shows. It is a usage error together with `-p`,
  `--stat` or `--format=json`, and an error for a history with more than 1024
  open branches.
- `log --decorate` prints the refs that name a commit after its id, as
  `(HEAD -> main, tag: v1, origin/main)`. It reads the refs once and prints
  each name with control characters escaped. It is a usage error together
  with `--format=json`.
- `log --all` starts the walk at `HEAD`, every local branch, every
  remote-tracking ref and every tag. A commit shows once. The flag is a usage
  error together with a revision or a range. `libkit::log::Query::all` selects
  it, and `libkit::log::ref_tips` lists the refs.
- `commit --allow-empty` is accepted. It makes a first commit with an empty
  tree when nothing is staged. A commit that has a parent never needed it.
- `checkout -- <path>...` restores the paths from the index. It runs
  `restore <path>...`, so it refuses a file with unstaged edits, and `-f`
  (`--force`) overrides the refusal.
- `checkout <rev> -- <path>...` restores the paths from `<rev>` into the index
  and the working tree. It refuses a file with unstaged edits, and `-f`
  overrides the refusal.
- `init <dir>` creates `<dir>`, nested levels included, and initialises it. It
  refuses a `<dir>` that is a symlink, a dangling one included, or a file.
  `init -q` (`--quiet`) drops the success line and never an error. `init` in
  an existing repository stays an error.
- `show-ref <pattern>...` keeps the refs that a pattern names: the full ref
  name, or its trailing path components. `main` keeps `refs/heads/main` and
  not `refs/heads/domain`. Several patterns give the union, and an empty
  pattern is a usage error. `show-ref` exits `1` with no output when nothing
  matches.
- `rev-parse --verify <rev>` takes exactly one revision, or `<rev>:<path>`,
  and prints its full ID. The object must exist in the store. Any other input
  prints nothing on stdout and exits `1`, or `64` when the count of
  revisions is not one. `-q` (`--quiet`) drops the message. It does not
  combine with `--abbrev-ref` or `--show-toplevel`.
- `add -n` (`--dry-run`) prints `add '<path>'` for each file that a real add
  would stage or update, and `remove '<path>'` for each deletion that `-A`
  would record. It writes no index and no object. It excludes `-p` and `-u`.
  `libkit::add::Request` has a `dry_run` field. It hashes without keeping any
  object, so a file of many new chunks costs no memory per chunk.
- `kit revert -m <parent-number> <merge>` reverts a merge commit relative to
  the chosen parent. `kit-core` takes the parent as the `mainline`
  argument of `ops::revert::revert`. A merge without `-m`, a number out of
  range and `-m` on a commit that is not a merge are errors.
- `kit branch -u <remote>/<branch> [<branch>]` (`--set-upstream-to`) records
  the upstream of a branch in the repo config, and `--unset-upstream` removes
  it. The remote-tracking ref must exist. `libkit::branch::set_upstream` and
  `unset_upstream` do the work.
- `rev-list` takes `-n <n>` and `--max-count=<n>`, which keep the first `<n>`
  commits, and a range `A..B` or `A...B` in place of a revision. It reads the
  range as `log` does.
- `log -p` (`--patch`) and `log --stat` follow each commit with its diff against
  its first parent, in the text of `show`. A root commit is diffed against
  an empty tree. The flags exclude each other and `--format=json`.
- `show`, `cat-file` and `rev-parse` take `<rev>:<path>`, the object at
  `<path>` in the tree of `<rev>`. `libkit::revspec::resolve_object`
  resolves it. The path is relative, has at most 4096 bytes and has no
  empty, `.` or `..` component. A missing path, a path through a file and a
  malformed path are errors.
- `kit push <remote> <src>:<dst>` pushes the local branch `<src>` to the
  remote branch `<dst>` on the path of a plain push, so the lease and the
  non-fast-forward check apply. Each side is a branch name or a
  `refs/heads/<name>` ref. A refspec push records an upstream only with `-u`.
  kit rejects a wildcard, a leading `+`, an empty `<src>` and a ref outside
  `refs/heads/`. `libkit::push::parse_refspec` and `plan_refspec` back it.
- `kit fetch --prune` (`-p`) deletes the remote-tracking refs of branches the
  remote lost (SPEC-TRANSPORT §1.3). It runs only after a complete, verified
  fetch, re-reads each candidate from the remote, and never deletes a local
  branch or a tag. `SyncOptions::prune` and `FetchReport::branches_pruned`
  carry it; `libkit::transfer::fetch_with_source` takes a `prune` argument.
  `kit fetch --prune` prints ` - [deleted]         (none) -> <remote>/<branch>`
  on stderr for each tracking ref it removes, and `--format=json` adds a
  `pruned` array.
- `kit branch -r` lists the remote-tracking branches as `<remote>/<branch>`,
  and `kit branch -a` lists the local branches and then the tracking branches
  as `remotes/<remote>/<branch>`. `libkit::branch::Query::scope` selects them,
  and `libkit::branch::Branch` has a `remote` field.
- `GetServerInfoResponse` has a field `max_tickets_per_advance` (field 22).
  A server advertises the most upload tickets one `AdvanceRefs` request may
  name. An absent field or a value below two means seven, and a value above
  1,024 is cut to 1,024. A server rejects a longer `ticket_ids` list with
  `invalid_argument`. The sync client and `kit-client` use it, as described
  under Changed.

### Changed

- **Breaking, format:** a chunked file's id commits the byte span of every
  chunk, so one log-size proof proves the chunk that holds any offset. Every
  chunked file id changes. A repository written before this change is
  refused with `IncompatibleRepoFormat` (`.kit/format` is now `bmt-v2`, and
  `kit_core::store::FORMAT_VALUE` is `"bmt-v2"`), and
  there is no migration. The id scheme of trees, blobs, commits and tags is
  unchanged, but a tree that holds a chunked file has a new id, and so does
  every tree, commit and tag above it.
  - The manifest is schema `0x02` of type `0x05`, `22 + 40 * n` bytes: the
    22-byte header, then per chunk a 32-byte id and the `u64` offset one
    past its last byte (`end`). `serialize::CHUNKED_ENTRY_LEN` (40) and
    `CHUNKED_HEADER_LEN` (22) export the sizes. Code that sized a manifest
    as `22 + 32 * n` updates the formula.
  - The metadata leaf is `domain_digest("kit-cblob-meta-v2", le64(total) ||
    le32(chunk_size))`. Each chunk leaf is `domain_digest("kit-cblob-chunk-v1",
    le64(start) || le64(end) || chunk_id)`, where `start` is the previous
    chunk's end (0 for the first).
  - A manifest is refused unless the ends increase, the last end is
    `total_size`, every span fits one Blob (`MAX_CHUNK_LEN`), and a fixed-size
    layout has the ends the layout gives. The new `KitError` variants are
    `ChunkedBlobLength`, `ChunkEndNotIncreasing`, `ChunkEndAboveTotalSize`,
    `ChunkLengthAboveLimit`, `FixedChunkEnd`, `ChunkedBlobLastEnd`,
    `ChunkLengthMismatch`, `ChunkNotBlob` and `ChunkedBlobNoChunks` (a total
    size with no chunks). `KitError` is not `#[non_exhaustive]`, so a `match`
    with no wildcard arm has to name them.
  - Every place that reads a chunk checks it against its span: reassembly,
    restore, diff, blame, the closure walk and the fetch check. A chunk that
    is not a Blob, or whose length differs from its span, is a typed error.
    The fetch check reads the first 10 bytes of each chunk
    (`ObjectStore::object_head`) and remembers each chunk's length, so a chunk
    named under two lengths is caught.
  - `ChunkedBlob::new(total_size, chunk_size, chunks)` takes `(Hash, end)`
    pairs. It has the new readers `ends()`, `span(index)`, `chunk_at(offset)`
    and `entries()`. `check_chunk_length` checks a chunk's length against its span.
  - `merkle::SpannedChunk` pairs a chunk id with its span. `verify_chunk`
    takes the span with the chunk id.
- **Breaking, format:** the disclosure bundle is version 3. A chunk payload
  and a chunk range header carry `start` and `end`, and a bundle of version 2
  is refused with `UnsupportedBundleVersion`. The length proofs are gone:
  `chunk_len_proofs`, `verify_blob_len_proof`, `LenProof`, `kit prove
  --with-offsets` and the `with_offsets` argument of the MCP `prove` tool are
  removed. `VerifyError::IncompleteLengthProofSet`,
  `UnexpectedLengthProofs` and `InvalidBlobPrologue` are gone, and the span rules take their place:
  `SpanOutsideFile`, `SpanAboveObjectLimit`, `FirstChunkStart`,
  `LastChunkEnd`, `ChunkBytesNotBlob`, `ChunkLengthDiffersFromSpan`,
  `RangePastSpan` and the new `FixedChunkLength`, a span that the fixed-size
  layout does not give. `VerifyError` is not `#[non_exhaustive]`, so a `match`
  with no wildcard arm has to name the new variants. The absolute offset of a
  range is always known, and the proof of a byte has the same size at any
  chunk index. `build_range_proof_from` takes no boundary hints and reads
  only the chunks the range touches.
- **Breaking, format:** the span container is KDSP version 2 and the proof
  bundle KDPB version 3. A span has no anchor: each chunk carries its span
  and the container checks that the spans chain.
  `verify::span::encode_span` takes no `anchor` argument. The new refusal reason is
  `span_chunk_chain`; the `span_anchor_*` reasons are gone. The import
  attestation `specVersion` is 2 (`IMPORT_SPEC_VERSION`), so an attestation
  of version 1 no longer verifies.
- **Breaking:** the types of the disclosure API follow the bundle:
  `verify::Selector::Range` has no `with_offsets` field,
  `DisclosedPayload::Chunk` and `DisclosedPayload::Range` gain `start` and
  `end` (`Option<u64>` for a range), and the `absolute_offset` of a range is
  a `u64`, not an `Option<u64>`. The enums are not `#[non_exhaustive]`, so a
  struct pattern adds the fields. `verify::span::SpanError` loses
  `AnchorInvalid`, `AnchorSelector`, `AnchorOffset`, `AnchorBinding` and
  `ChunkBytes` and gains `ChunkChain`, so the reasons `span_anchor_*` and
  `span_chunk_bytes` are gone and `span_chunk_chain` is new.
  `RangeProofError` loses `InvalidBoundaries` and `HintMismatch`.
- **Breaking:** the `known` callback of `verify::verify_push` and the other
  closure walks returns `verify::Known` (`No`, `Yes` or
  `Blob(content_len)`) instead of a `bool`. The walk checks a known chunk's
  length against its span only when the caller answers `Blob(len)`. A
  manifest with a chunk answered `Yes` is reported corrupt, so a caller with
  no length for a known chunk fails closed. The walk also holds a known blob
  to the types that the edge into it allows: a directory entry of mode `Tree`, the
  tree of a commit or the target of a tag whose type is not a blob, when it
  names an id
  answered `Known::Blob`, is reported corrupt, as it is for a blob the walk
  reads.
- **Breaking, kit-wasm:** `verify_chunk` takes `start` and `end` after the
  chunk id. `chunked_blob_decode` returns `ends` with the existing keys. A
  chunk disclosure and a range disclosure carry `start` and `end`, and
  `absolute_offset` is always a number. `verify_disclosure` keeps
  `commit_id`, `leaf_id`, `signer`, `signature_valid` and `path` as they were.
  A range disclosure of a plain blob carries `start` and `end` as `null`.
  `chunked_blob_encode` returns the new id of the manifest.
- **Breaking, CLI:** `kit prove --format=json` has no `selector.with_offsets`
  key. `kit verify-proof --format=json` prints `start` and `end` for a chunk
  or a chunk range (`null` for a plain blob), and `absolute_offset` is never
  `null`.
- **Breaking:** the fields of `kit_core::object::ChunkedBlob` are private, so
  every value is one that `deserialize` accepts. Build one with
  `ChunkedBlob::new(total_size, chunk_size, chunks)` (the chunks are `(Hash, end)`
  pairs, see the first entry above), which returns
  `Result<ChunkedBlob, KitError>` and refuses what the decoder refuses:
  `KitError::TooManyChunks` above `MAX_CHUNKS`,
  `KitError::ChunkedBlobTotalSizeInvalid` for a `total_size` above
  `MAX_CHUNKED_TOTAL_SIZE`, `KitError::ChunkEndNotIncreasing`,
  `KitError::ChunkLengthAboveLimit`, `KitError::ChunkEndAboveTotalSize` and
  `KitError::FixedChunkEnd` for an entry (each names the entry's index, and
  they are checked in that order), `KitError::ChunkedBlobNoChunks` for a
  non-zero `total_size` with no chunks, and `KitError::ChunkedBlobLastEnd` for
  a last end that is not `total_size`. Read a manifest with
  `total_size()`, `chunk_size()` and `chunks()`, which returns `&[Hash]`, and
  take the chunk list by value with `into_chunks()`. Struct literals,
  destructuring and field reads no longer compile. The leaf layout of a manifest's tree
  (the metadata leaf, then the chunks) is stated once, and the leaf count,
  the id fold, the proofs and the chunk positions derive from it.
- **Breaking:** the upload ticket allowance follows the server.
  `kit_client::Limits` has a new field `max_tickets`, the most tickets one
  advance may name, the packlist node's included. `Limits::from_server_info`
  fills it from `max_tickets_per_advance`: seven when the field is absent or
  below two, and at most 1,024. `Limits::default()` holds seven. The sync
  client (the CLI and `libkit`) uses the advertised value in place of the
  fixed seven, for the split of a push and for the check of an advance.
  `Plan::prepare` refuses a plan with more ticketed data packs than
  `max_tickets - 1`, where it refused more than six, and `Push::run` refuses a
  plan whose `max_tickets` is above the limit of the server it reaches. The
  public function `kit_client::advance_ticket_limit` holds the rule, with the
  constants `DEFAULT_TICKETS_PER_ADVANCE` and `MAX_TICKETS_PER_ADVANCE`, and
  the sync client uses it too. `kit_client::data_pack_budget` returns
  `max_tickets - 1` with no floor, so a `max_tickets` below two gives a budget
  of zero; `Plan::prepare` then fails with the limit error at the first
  ticketed data pack, and prepares any plan that holds none.
  `kit_core::protocol::UploadLimits::tickets_per_advance` is now
  `data_packs_per_advance`, the data packs one advance may carry: one fewer
  than the ticket allowance. The sync client takes the value from
  `data_pack_budget`. The unticketed fallback of six is gone, and
  `plan_push_steps` with no ticket allowance returns one step. Code that builds
  a `kit_client::Limits` with a struct literal adds the field or ends the literal with
  `..Limits::default()`. The field `max_tickets_per_advance` is also public on
  `kit_rpc::transport::kit::transport::v1::GetServerInfoResponse` and
  `GetServerInfoResponseView`, so a struct literal that names every field
  there no longer compiles. Add the field, or end the literal with
  `..Default::default()`. No trait of `kit-client` changes.
- **Breaking:** a fetch holds no repository lock while it downloads and
  applies packs. It downloads, checks, applies and records each pack as it
  arrives, in chain order, and stages nothing on disk, so `add`, `commit` and
  `checkout` run during a clone of any size. It takes `worktree.lock` only
  around the tracking-ref write and the checkpoint. That wait has no
  deadline unless `SyncOptions::lock_wait` sets one, sends `SyncEvent::WaitingForRepoLock` once, and ends on an
  interrupt. A failure part way leaves the applied packs in the store and in
  the applied-packs record, now appended as each pack lands (a record that
  cannot be written still warns once for the fetch, as before); the next fetch
  skips them, and heals if a gc pruned them meanwhile. A delta base missing
  after a skipped pack now clears the record and retries once, as a missing
  closure object already did. `SyncOptions::staging_dir`
  and its builder `SyncOptions::with_staging_dir` are removed, so a field read
  or a call no longer compiles. Remove them; a fetch stages nothing and needs
  no replacement. The publish step no longer fails with `SyncError::RepoLock`
  when another process holds `worktree.lock`: it waits, unless `SyncOptions::lock_wait` bounds the wait. A caller
  with an observer that never cancels waits as long as the holder does, and a fetch
  that waits holds its prune guard, so gc prunes nothing meanwhile.
- **Breaking:** `kit gc` counts no chunk of a chunked file toward its 10,000,000-object
  cap. It keeps the chunk ids apart in a sorted list that it deduplicates as
  it grows, so memory stays near twice the 32 bytes of each distinct chunk
  id. gc refuses a repository of more than 134,217,728 distinct live chunks, as
  `GcRootsError::TooManyChunks`. It reads the type of each chunk before it
  deletes anything, and refuses a chunk that is not a blob, as
  `GcRootsError::ChunkNotBlob`, which names the manifest. Its sweep lists one
  object directory at a time. The summary line shows the live chunk count.
  The gc mark returns a `LiveSet`, and `GcReport` has a `live_chunks` field.
- `kit add`, `status` and `stash` take a worktree file up to 128 GiB, the
  bound of a `ChunkedBlob`, and so does `diff --stat` for binary content.
  Memory is one window of chunks plus a few copies of the list of chunk ids
  and end offsets, 40 bytes for each chunk, while the manifest is stored. The
  line diff of text content above 1 GiB fails with the
  new `WorktreeError::ContentTooLarge`. The hasher refused a file
  above 1 GiB before it read a byte. A file of 1 MiB or less that grows past 1
  MiB while it is read is stored chunked. It was stored as one oversized blob.
  A file above 128 GiB still fails with
  `WorktreeError::FileTooLarge`, which now carries the limit that applied
  (`FileTooLarge { path, limit }`), and nothing is written.
  `worktree::MAX_FILE_BYTES` keeps its value and its meaning, the limit of a
  reader that holds a whole file. **Breaking:** `WorktreeError::FileTooLarge`
  changes from a tuple to a struct variant.
- **Breaking:** `ChunkedBlob::check_reassembled_size` takes a `u64`, so a
  restore of a file above 4 GiB passes the check on a 32-bit target.
  `kit-sync` no longer exports `warn_if_served`, `WORKTREE_LOCK` and
  `SERVE_LOCK`; `kit_core::repo_lock` has the lock names and `is_served`.
- `kit clone --depth` says that a clone holds the full history so that every
  commit verifies with its ancestors. It still exits `64`.
- A fast-forward pull rewrites only the files the new tip changed. It wrote
  every tracked file again, and read each chunk of a large file again. An
  unchanged file keeps its inode, its mtime and its stat cache. The safety
  check that refuses to overwrite local work is unchanged, and so are its
  messages. A tracked file that another process grows past the one-blob size
  while the check reads it hashes differently from the index, so the pull
  refuses with the usual message and does not fail the check. A resumed pull still writes
  every file.
  **Breaking:** `restore_tree_to_worktree_with` skips
  entries equal to `base_tree` when `clean` is set too, where it skipped only
  when `clean` was not set, and so does the new
  `restore_tree_to_worktree_observed`. A caller that passes both must have
  proved that the worktree holds no untracked path outside the ignore rules.
  The new `kit_sync::worktree::restore_worktree_and_index_from` takes the
  base tree.
- `Tree` and `ChunkedBlob` ids come from a streaming fold that holds one node
  per level, so an id costs O(log n) memory, not about 96 bytes per chunk.
  `merkle::ChunkedIdFold` computes a `ChunkedBlob` id from its header fields
  and its entries, one at a time or as the raw entry bytes of a manifest, so a
  caller need not decode the manifest. `ChunkedIdFold::new` takes the header
  fields (total size, chunk size and chunk count) and returns a `Result`, `push` takes the chunk and its end,
  `push_entries` takes raw entry bytes, and `finish` returns the id. A partial
  entry is `KitError::ChunkedBlobLength`. `serialize::check_chunked_header`
  takes the total size and the chunk count and checks the header first, with
  the decoder's rules and no layout. **Breaking:** `MerkleError` gains
  `TooManyLeaves`.
- **Breaking:** `kit_core` no longer exports `ops::graph::MAX_ANCESTORS`,
  `collect_ancestor_set`, `reachable_closure`, `reachable_closure_checked`,
  `ops::live_objects` and `transfer::plan_pack`. Only tests used them. Use
  `reachable_objects`, `reachable_snapshot`, `plan_pack_with` and the walks the
  commands run. Each capped history walk takes the cap and the limit name of
  its caller and reports it in `AncestorError::Limit`.
- `kit gc` keeps the result tree of an unfinished merge, cherry-pick, revert
  or rebase, and the commits of an unfinished bisect. A gc after the grace
  period could prune them while the operation was waiting to resume. The
  result tree is a root only while its operation is in progress. `kit bisect
  reset` removes a state file it cannot read, so a damaged file no longer
  blocks gc. `GcRootsError` has a `Bisect` variant for such a file. When an
  older gc already pruned one of those objects, or part of the closure of one,
  gc skips that root instead of failing, and `GcReport::skipped_state_files`
  lists the state file that named it. `kit gc` prints one warning for each
  such file. **Breaking:** `GcReport` is no longer `Copy`, and has the field
  `skipped_state_files`. `conflict_state::result_tree_path` is new and public. A
  missing object that a ref or any other root reaches still fails gc. The
  objects of a skipped root's closure that the store still holds are not kept
  for that root, so a gc prunes them like any other unreachable object.
- **Breaking:** `PackError::PackfileTooLarge` reads `pack exceeds a size
  limit: ...` and names both causes, the payload sum and the decoded-byte
  budget. `PackError` has a new variant, `OverReadLimit(ReadLimit)`, which
  names the body limit, the decoded-byte budget or the entry bound.
  `rewrite_excluding` returns it, where it returned `PackfileTooLarge`, for a
  rewritten pack a writer would not seal (above the fetch body limit, the
  decoded-byte budget or `MAX_WRITE_ENTRIES` entries): a changed rewrite of a pack that an
  older writer sealed above the 1 GiB budget (it could decode up to 16 GiB)
  is refused, whatever limits the caller decodes with, and an unchanged pack
  is still returned as it is. `ReadLimit` is `#[non_exhaustive]`.
- **Breaking:** `verify::verify_chunk_with_meta`, `merkle::verify_chunks_range`
  and `merkle::verify_chunks_multi` are removed. They checked the fold only and
  had no caller. `verify::verify_disclosure` verifies a chunk with the span
  rules, and `merkle::verify_chunk` says in its first line that it checks the
  fold only.
- **Breaking:** `SyncError` has a new variant, `RemoteObject`.
  `libkit::transfer::Error`, which is `#[non_exhaustive]`, has it too. A fetch whose history has a chunk of another
  length than its span, or a chunk that is not a blob, fails with it. The
  check reads the whole closure of the fetched tip in the local store, so the
  text says "fetched history has a chunk that does not fit its manifest" and
  does not say who sent it. It was `SyncError::Store`. It is not a trigger to
  rebuild the applied-pack record. A caller that matches `SyncError` with no
  wildcard has to name it.
- **Breaking:** the closure walk fetches each chunked-file manifest a second
  time, to check its chunk lengths after the walk. It keeps only the ids of
  the manifests it reads, so a history with many versions of a large file does
  not hold all their manifests at once. An `ObjectSource` has to
  serve a manifest again; with a source that serves each id only once, the walk
  reports the manifest corrupt ("manifest absent when its chunks were checked").
- **Breaking:** the text of `KitError::TooManyChunks` reads
  `chunked_blob.chunk_count > 8_388_608`. It read `> 1_000_000`. Code that
  matches the message text updates the number. The variant is the same.
- **Breaking, CLI:** `kit verify-proof` exits `65` (`DATAERR`) when the commit's embedded
  signature does not verify, with or without trust roots. It used to print
  `ok: ... (INVALID signature)` and exit `0` unless trust roots were loaded.
  It now prints `bad:` instead of `ok:`, and writes no `--payload-out` file.
  The report still shows what the bundle disclosed.
- **Breaking, CLI:** `kit diff`, `kit show` and `kit format-patch` print `Binary files differ`
  for a binary pair of stored blobs after a read of the first bytes of each
  side. They read both sides whole before. A stored text blob or a worktree
  file above the in-memory limit now fails `kit diff` and `kit show` with
  exit `66` (`NOINPUT`), as `kit add` does, where they exited `1`. `kit status`
  exits `66` for a worktree file above 128 GiB. `kit diff` prints no header line for a file whose patch it
  cannot read.
- **Breaking:** `AppliedPacks::insert` is removed. `AppliedPacks::record_applied`
  replaces it.
- **Breaking:** exhaustive types gain members and two functions gain an
  argument; a struct literal, a `match` or a call adds them.
  `ops::revert::revert` takes a `mainline` argument, and
  `RevertError` gains `MainlineForNonMerge` and `BadMainline`. `StashError`
  gains `IgnoredPathInTheWay`. `transfer::packmap::ChainState` gains
  `Rollover`. `GcReport` gains `temp_files_pruned`. `VerifyError` gains
  `PayloadTypeMismatch`. `WorktreeError` gains `ContentTooLarge`. In libkit,
  `transfer::fetch_with_source` takes a `prune` argument, `linked::remove`
  takes `force_locked`, and these structs gain fields: `add::Request`
  (`dry_run`), `commit::Request` (`allow_empty`), `merge::Request` (`no_ff`),
  `rebase::Request` (`upstream`, `branch`), `log::Query` (`all`),
  `branch::Query` (`scope`), `branch::Branch` (`remote`) and `linked::Entry`
  (`locked`).
- **Breaking:** the generated SSH frame enum `Body` in `kit-rpc`, and its view,
  gain `ReadRepoCursor` and `ReadRepoCursorResponse`, so a `match` with no
  wildcard arm has to name them.
- **Breaking:** `kit_transport_file::temp_path` is private. `create_temp`
  replaces it: it creates the temporary file next to a destination with
  `create_new`, takes the next name when one is taken, and returns the path
  and the open file. A caller of `temp_path` that created the file itself
  calls `create_temp`.
- **Breaking:** `RestoreError` in kit-core is `#[non_exhaustive]` and has a
  new `File` variant that carries the path of the file that failed. The
  function `restore_temp_sibling` is gone. `is_restore_temp_name` replaces
  it and takes a name only, because a restore temporary name no longer
  contains the name of the file it replaces. Code that matches
  `RestoreError` needs a wildcard arm.
- **Breaking:** `BisectError`, `RebaseError` and `BlameError` in kit-core
  are `#[non_exhaustive]`, and each has a `History` variant that carries
  the `AncestorError` of a history walk. A commit that cannot be read
  gives `AncestorError::Unreadable` with its id, a parent that is not a
  commit gives `AncestorError::NotACommit` with its id, and a walk over
  its cap gives `AncestorError::Limit` naming the limit. This covers the
  range and good walks of bisect, the replay and base walks of rebase, the
  first-parent chain of `kit blame --reverse` and the ancestry walk of the
  copy tie-break of blame. An object whose bytes match its id but do not
  decode now fails with an error that names it. Code that matches these
  enums needs a wildcard arm.
- **Breaking:** `libkit::log::Error` no longer has the `WalkRangeBase` and
  `WalkMergeBase` variants. No walk returned them: a commit that cannot be
  read gives `ReadCommit`, and an object that is not a commit gives
  `NotACommit`.
- A push plans from what changed. It reads the history of the remote head and
  walks only the commits the remote lacks, and for each one it keeps the tree
  entries that differ from the trees of its parents. It no longer walks two
  whole closures. A chunk of a large file counts toward no cap, so a repository
  of many large files pushes. The walk's cap is 10,000,000 held commits, new
  commits and kept objects, and it fails with `OperationLimitExceeded`
  (`10,000,000-object push walk`). A
  file that returns at a path the remote head's snapshot does not hold, a file
  reverted to an older version, a directory restored after the remote head
  deleted it, and a chunk shared with a file the remote lacks are sent again,
  up to a whole file or directory. In a push cut into steps, each step
  counts as the remote head for the next, so a directory deleted in one step
  and restored in a later one is sent again too. A history the remote holds and
  this store lacks no longer makes the push send everything.
- Building a proof no longer holds the leaves or the levels of the tree. One
  pass over the leaves keeps one pending node per level and the siblings the
  proof names. A proof of a manifest of 8,388,608 chunks took about 770 MiB
  of memory above the manifest itself and now stays within the manifest's own
  size. The proof bytes, ids and signatures are the same.
- **Breaking:** `kit_core::pack::PACK_ENTRY_RESIDENT_COST` is 896, up from
  704: a pack read charges that many bytes of memory per entry. The old
  figure was below the real cost of a pack read with a long store path. A
  client now refuses a pack of more than about 2.40 million entries (a small
  pack) or 4.79 million entries (a 256 MiB pack), where it refused more than
  about 3.05 million and 6.10 million. A push seals a pack before it holds
  more than `pack::MAX_WRITE_ENTRIES` entries (1,198,372), half the
  small-pack figure, where it sealed at the format's 10,000,000. The other
  half of the reader's memory floor stays free for the objects of the pack.
- A fetch keeps gc from deleting its objects with a prune guard, so
  `kit gc --grace-secs 0` run during a fetch prunes nothing the fetch wrote or
  reused. gc reports those objects as kept.
- The closure check before a fetch publishes a ref reads each chunk's type
  and no longer counts chunks toward its 10,000,000-object cap. A repository
  of many large files can be fetched.
- `kit add` makes the chunks of a large file durable in windows of 4,096
  chunks, and no longer stages every chunk of the file until the command
  ends. The staged set of one file stays bounded whatever the file's size. The
  chunks become visible before the index names them. A command that fails
  leaves them unreferenced, and `gc` collects them. `ObjectSink::checkpoint`
  and `WriteBatch::checkpoint` make the objects stored so far durable and
  visible while the batch stays open.
- `kit status` keeps no copy of the new chunks of a changed file. The snapshot
  holds the file path, the offset and the length of each chunk, about 64 bytes
  per chunk, and reads a chunk back from the file when a comparison needs it.
  The read checks the chunk's id, so a file that changed under the snapshot
  fails the read. `ObjectSink::put_chunk_parts` and `ChunkOrigin` carry the
  origin to a sink.
- `kit cat`, `kit cat-file -p` and `kit show` write a chunked blob one chunk
  at a time, and `kit rm` and `kit restore` compare a worktree file with a
  chunked blob one chunk at a time. Memory is one chunk, whatever the file's
  size. A closed output still ends `kit cat` and `kit show` without an error.
  `worktree::write_blob`, `worktree::content_eq_reader` and
  `worktree::file_content_eq` stream.
- A `ChunkedBlob` holds up to 128 GiB and 8,388,608 chunks (SPEC-OBJECTS §7).
  It held 1 GiB and 1,000,000 chunks before, and an earlier reader refuses a
  larger manifest. Writers now refuse any manifest a reader refuses. Readers
  that hold a whole file in memory (`read_blob`, blame and the git export)
  refuse content above 1 GiB with a typed error before they read a chunk.
- A push prefers packs of at most 256 MiB (`DEFAULT_PACK_PAYLOAD_CAP`), down
  from 4 GiB, so a push holds one pack of that size and one prepared batch in
  memory. `PushOptions::pack_payload_cap` is the preferred size and still takes
  any value up to the format limit of 4 GiB. One object larger than the cap
  still goes into a pack of its own. A push uses larger packs only when a
  single commit cannot fit one advance's data packs otherwise: it raises the
  size for that push, once, to what that commit needs, never past the format
  limit, the body limit every fetch applies (4 GiB, header and trailer
  included) or the largest pack the remote accepts. Against a server that does not
  advertise `max_tickets_per_advance`, one commit of content that does not
  compress can then carry about 24 GiB, where it carries about 1.5 GiB at the
  preferred size. Content that compresses is limited to 6 GiB decoded (see the
  decoded-byte budget entry). A commit
  that does not fit even then is refused before any upload, with
  `PushSplitLimit` when its weight passes what the largest packs hold and
  with `PushTooLarge` when packing leaves it just over. A push that raises
  the size holds up to two packs of that size in memory (one pack and one
  prepared batch). The `kit` command has no flag to raise the cap.
- A push seals only packs that every reader accepts. A pack stays within the
  fetch body limit of 4 GiB even when the remote advertises no pack limit (a
  `kit+file://`, `kit+ssh://` or `kit+s3://` remote). It stays within the
  bytes a pack read decodes, so objects that compress well no longer make a
  pack a read refuses (see the decoded-byte budget entry below). It holds at most
  `pack::MAX_WRITE_ENTRIES` entries.
  A push that sealed such a pack succeeded, and a clone then failed. One rule
  decides every seal, `pack::PackFill::seals_before`, with
  `pack::serialized_limit` and `pack::serialized_bound`. The push, the
  planning of its split, `kit_client::Plan::prepare` and the closure export
  all use it, and `pack::rewrite_excluding` refuses a rewritten pack that
  a writer would not seal (see the `PackError` entry above). When the remote issues
  upload tickets, a single commit that adds more than the data-pack budget
  (one fewer than the ticket allowance) times `MAX_WRITE_ENTRIES` new objects,
  about 7.2 million at seven tickets, is now refused with `PushTooLarge` when
  its packs need tickets, because a writer seals no more entries than that per pack. `Plan::prepare`
  also cuts the server's `max_pack_bytes` to the fetch body limit.
  `PackWriter` reports `total_decoded` and `serialized_len`, and
  `PreparedRaw` and `PreparedDelta` report `decoded_len`. `pack::delta_decoded_len`
  and `pack::MIN_TOTAL_DECODED` are public. `kit+file://`
  refuses to store a pack above the fetch body limit, as the S3 transport
  does.
- Planning a push no longer pairs the chunks of a file with more than 65,536
  chunks (about 4 GiB) by content when an edit changes its chunk count. It
  read every chunk of both versions for that. Its changed chunks are sent
  raw.
- A pack a kit writer seals decodes under `DecodeLimits::default()`, the
  1 GiB budget of the smallest reader (`kit_client::unpack`,
  `rewrite_excluding` and the window reader), where it was bounded by the
  cap of `PackReader::read` (2 to 16 GiB). `PackFill::seals_before` counts
  the bytes a pack decodes and the longest delta base a reader holds at once
  against that budget, and a push and `Plan::prepare` use it. The closure
  export writes raw entries only, and a rewritten pack is held to the same
  budget (see the `PackError` entry above). `DecodeLimits::default()` and the cap of
  `PackReader::read` are unchanged. A push that sealed one pack of compressible
  content of up to 16 GiB decoded now seals one pack for each 1 GiB.
  - The deltas that share an external base are written next to each other,
    so a reader holds one such base at a time. The plan lists deltas ordered
    by base and then target, and a writer that is given a delta whose base
    other deltas have followed counts that base as held across them, so the
    count holds for any order. `rewrite_excluding` counts the bases from where
    the deltas of its output lie. A history of many large bases refused on
    read before.
  - A compressed entry keeps its frame only when the bytes it decodes to plus
    its whole wire payload fit that budget. The window reader charges both
    for an entry that straddles windows, so a 1 GiB object that compresses to
    64 MiB was refused by it. Such an entry is stored plain now.
  - The largest commit a 7-ticket remote takes, six data packs, is
    6 × 1,198,372 = 7,190,232 objects. By bytes, content that compresses is
    now limited to 6 GiB decoded (it was 6 × 16 GiB), and content that does
    not compress is limited by the 4 GiB body limit of each pack, about
    24 GiB, as before.
  - A delta whose result, stream and base pass that budget on their own is
    sent raw by the planner, and `Plan::prepare` refuses one a caller
    supplies with `Error::Limit`. No reader of the budget takes such a delta.
  - `PackFill::seals_before` takes an `Incoming` (made with
    `Incoming::raw` or `Incoming::delta`), and `PreparedRaw::incoming` and
    `PreparedDelta::incoming` build one. Also public: `pack::delta_base_len`,
    `pack::delta_fits_reader`, `PackWriter::newly_held`,
    `PackWriter::peak_resident_bases`, `PackFill::{with, entries,
    serialized_bound}` and `Default` for `PackFill`.
- `kit log -n N` from one revision streams the history while each commit
  has at most one followed parent, and stops after N commits. On one ext4
  disk with 1,000,000 linear commits, `kit log -n 20` went from about 8 s
  and 1.2 GB to about 4 ms and 8 MB, and the full log from about 8.2 s and
  1.2 GB to about 5.2 s and 415 MB. With `--first-parent` the whole walk
  streams. A history with a merge near the tip still reads every reachable
  commit before it prints. The output is unchanged.
- The file transport and `kit serve` lock each ref instead of the whole root.
  A ref write holds the repo lock shared and the lock of the one of 256
  stripes that the ref maps to, so writes to refs in different stripes no
  longer wait for one another (SPEC-REFS §5.1.1). Measured with single-ref
  compare-and-swap writes on one 4-CPU VM with an ext4 disk, 32 writers to 32
  refs in one root went from about 1,100 to about 2,500 writes per second; 32
  writers in separate roots on the same disk reached about 7,000, so the limit
  is inside one root. Writes to one ref still serialize, and `FileTransport::with_ref_lock` still excludes
  every ref write. `FileTransport::with_ref_lock_for` is the single-ref
  entry point.
- Batched object writes, such as `kit add`, start each object's write
  barrier on a background pool as soon as the object is staged. Before, every
  barrier waited for commit. The device wait now overlaps chunking and
  hashing. Objects still become visible only after the batch's full flush.
- FastCDC cuts chunks on up to 8 threads. The boundaries are byte-identical
  to the single-threaded chunker, so the object format does not change.
- The file transport advances a branch head and its packmap under the locks
  of both refs (SPEC-REFS §5.1.1). It checks both conditions before it
  writes either, so a conflict changes nothing, and it puts the packmap back
  when the head write fails. An advance that creates a ref holds the repo
  lock exclusive, so a clash with a ref created at the same time is reported
  as `InvalidRef` and leaves nothing behind. The file transport still offers
  no atomic advance: a reader can see the new packmap with the old head.
- A push that would grow a packmap chain past the re-baseline depth (64 by
  default, `KIT_PACK_REBASELINE_DEPTH`) replaces the chain with one node
  that lists every pack of the chain and then its own (SPEC-TRANSPORT §7.2).
  It uploads only its own packs, and a fetch into an existing clone downloads
  only the new ones. Before, such a push to a Connect server uploaded the
  full closure of the tip again and every clone downloaded it again, and a
  chain on any other transport grew by one node with each push. The node
  holds everything the chain held, so every transport and every head
  condition allows it. A node lists at most 4,096 packs,
  131,080 bytes: a chain that holds more keeps appending. The limit is the
  public constant `kit_core::transfer::packmap::ROLLOVER_MAX_PACKS`. A reader
  accepts the node as before. A fresh clone downloads every pack of the branch.
  With the `fetch-grow` row of the multi-writer benchmark, the largest
  upload of one push among 1,000 pushes of a 1 KiB change went from 740,447
  bytes to 32,120 bytes, and a clone after them from 41 packs and 84 requests
  to 1,001 packs and 1,044 requests (docs/PERFORMANCE.md).
- The file transport reports `Transport::supports_serialized_advance`: its
  advance is serialized for writers, but a reader, or a crash, can see the
  new packmap with the old head. Force pushes over `kit+file://` take the
  guarded force driver, which plans again when another writer replaces the
  chain its plan read.
- The FastCDC cutter jumps over runs of one byte value, such as the zero
  blocks of a sparse image, once the rolling hash reaches its fixed point.
  The cut points do not change.
- `kit checkout`, `pull`, `merge`, `rebase`, `revert`, `cherry-pick` and
  `worktree add` record the stat cache of each file they write in the index.
  The next command no longer re-hashes those files, so the safety check of a
  second checkout and the first `status` after a checkout skip reading them.
  kit-core exposes this as `restore_tree_to_worktree_observed`.
- An ignore check of one path, such as `kit add <path>` and the restore
  safety check, slices each ancestor directory out of the path instead of
  building a new string for it.
- An ignore list with 32 or more literal-basename and `*.ext` patterns indexes
  them, so a check looks a path's name and last extension up instead of
  testing every pattern. Patterns with more than one dot stay in the scan. The
  last match still wins and the result does not change. A smaller list takes
  the plain scan.
- The S3 transport reads the refs of a listing with at most 16 requests in
  flight, not one after another. Against a local server that delays each
  read by 5 ms, a listing of 1,000 refs went from about 6.4 s to about
  0.4 s. The request count and the result do not change: refs come back in
  name order, a 404 skips the ref, and any other failure fails the listing
  (SPEC-TRANSPORT §6).

### Fixed

- A push checks each chunk it sends: the plan reads the head of the chunk,
  requires a blob and compares its length with the span of the manifest, as a
  fetch does, and fails before anything is uploaded. `kit gc` takes a blob
  only as a chunk, as every other reader does.
- `kit restore --staged --worktree` restores a clean file. It refused every
  clean file, because the check for unstaged edits compared the worktree with
  the index after the staged step had rewritten it.
- `kit prove --range` with an offset and length that overflow exits 65, like
  every other bad range. A `.kit/format` longer than 64 bytes or not UTF-8 is
  an incompatible repository format.
- `kit add -p` skips a binary file after a read of its first bytes, and
  refuses a text file above the in-memory limit, or a staged blob above it,
  with exit `66`. It read the whole file and the whole staged blob first.
- `kit merge --continue` and `kit rebase --continue` hash a resolved file one
  chunk at a time, and no longer read it whole to hash it. The scan for
  conflict markers skips a file above 1 GiB, where it failed on one.
- `reachable_objects` and `reachable_snapshot` return
  `OperationLimitExceeded` at the 10,000,000-object cap instead of a cut set.
  A push no longer sends a pack without the objects past a cut and then moves
  the branch: its walk fails at its own cap.
- `kit stash` removed ignored files from the working tree and did not save
  them, so `stash pop` could not bring them back. A stash now removes only
  the paths it saved. It refuses, before it changes anything, when HEAD needs
  a path that an ignored file holds. The clean sweep of a restore keeps
  ignored files below a directory that the target lacks, and keeps that
  directory. The restore safety check no longer refuses an untracked
  directory that only holds a target path or only holds ignored files.
- A pull no longer removes an empty untracked directory inside a subtree the
  new tip did not change.
- A closure of exactly the walk cap is complete. The walk reported it cut when
  an object it had already seen was still queued, so a repository of exactly
  10,000,000 objects failed a fetch with `ClosureTooLarge`.
- A file above 1 MiB at stat time that is at most 1 MiB when it is read is
  stored as one blob, as the same bytes are in a file of that length. The
  stored form depends only on the bytes read, whether the file grew or shrank
  in between. Before, it was stored chunked, and the next `status` reported a
  change that was not there.
- `kit bisect reset` exits non-zero with `remove state: ...` when it cannot
  remove the state file. It ignored the failure.
- Every `kit bisect` command that writes the state file takes the worktree
  lock that `kit gc` holds across its mark and sweep. `bisect run` takes it
  around each state write, because its checkout of a candidate takes the lock
  too.
- Branch and remote names up to the file system limit work for create, fetch
  and clone. Ref, index and file-transport writes name their temporary file
  `.kit.tmp.<pid>.<seq>`, which does not contain the name of the file it
  replaces. Before, a ref name segment of 236 bytes or more failed with
  `ENAMETOOLONG`, so one such branch on a remote made every `kit fetch` and
  `kit clone` of it fail. `kit serve` sweeps crashed uploads by the new name.
- Restore writes a file through a temporary name of fixed length,
  `.kit-restore-tmp.<pid>.<counter>`, so a file name of up to 255 bytes
  checks out, clones and pulls. Before, a name of 240 bytes or more failed
  because its temporary name passed the file system limit. A restore never
  opens, follows or removes a file that already has a temporary name; it
  takes the next counter value. Pull recovery sweeps an untracked regular
  file with that name shape, and the rule no longer needs a tracked sibling.
- A restore I/O error names the file, as a path relative to the restore root.
- A restore that fails while it writes a file, sets its mode or renames it
  into place removes the temporary file it created. Before, a failed
  checkout, pull or stash left a `.kit-restore-tmp.<pid>.<counter>` file or
  symlink in the worktree, which `kit status` listed and `kit add` staged.
  A killed restore still leaves one for pull recovery to sweep.
- `kit log` and `kit rev-list` fail with an error that names the limit when
  a walk reaches more than 1,000,000 commits. They used to stop there and
  print the newest commits as if they were the whole history. The excluded
  side of a range (`A..B`, `A...B`) shares that limit; it used to stop
  silently at 10,000 commits, which let excluded commits through.
- `kit rebase` and `kit bisect` walk up to 1,000,000 ancestors of the base of
  a rebase and of a good commit, as `merge` and `log` do. A longer walk fails
  with an error that names the 1,000,000-commit limit. A rebase still replays
  at most 10,000 commits, and a bisect keeps at most 10,000 skipped commits;
  one more fails with an error. They used to stop at 10,000 ancestors
  silently: a rebase could replay only the newest commits of a long branch,
  or replay commits its base already holds, and bisect could offer commits
  that are known good.
- `kit rebase` fails before it changes anything when a commit to replay
  or an ancestor of the base is missing, corrupt or not a commit. It used
  to end the walk there. It then dropped a missing commit of the branch
  and every commit below it, and after a missing commit in the base's
  history it replayed commits the base already holds.
- The excluded side of a `kit log` range (`A..B`, `A...B`) fails when one
  of its commits is missing, corrupt or not a commit. It used to skip such
  a commit, so the range printed ancestors of `A` that it leaves out. The
  error is `libkit::log::Error::ReadCommit` or `NotACommit`, as on the
  included side.
- `kit git format-patch A..B` fails before it writes a patch when an
  ancestor of `A` is missing, corrupt or not a commit. It used to skip such
  a commit, so the series held patches for ancestors of `A`.
- `kit bisect` fails when a commit of the range, or an ancestor of a good
  commit, is missing, corrupt or not a commit. The range walk used to end
  at such a commit and the good walk used to skip it, so bisect could miss
  candidates or offer commits that are known good.
- `kit merge-base`, `kit merge-base --is-ancestor`, `kit merge`,
  `kit diff A...B`, `kit diff --merge-base`, the ancestry filters of
  `kit branch`, the fast-forward check of `kit pull` and of the git bridge
  pull, and the copy tie-break of `kit blame` read every commit of their
  merge base or ancestry walk. A commit that is missing, corrupt or not a
  commit used to end the walk there: `kit merge-base` printed no base or a
  wrong one, `--is-ancestor` answered "no" with exit 1, and `kit merge`
  and `kit diff` could use a wrong base. They now fail with an error that
  names the commit: `kit merge-base`, `kit merge`, `kit diff` and
  `kit branch` exit 65, print nothing on stdout, and change nothing.
  `libkit::merge::Error::History`, `libkit::diff::Error::History` and
  `libkit::branch::Error::History` carry the error. Push keeps the lenient
  walks.
- `kit bisect` fails with an error that names the limit when a range has
  more than 1,000,000 candidates. Its candidate walk used to have no limit.
- `kit git format-patch` fails before it writes a patch when the two sides
  of its range would read more than 1,000,000 commits together, with an
  error that names the limit. Both walks used to have no limit.
- `kit blame --reverse` fails with an error that names the limit when the
  first-parent walk from the end of its range holds more than 1,000,000
  commits. It used to collect the whole chain with no limit.
- The file transport and `kit serve` report a ref absent when a ref file
  sits above its name (`refs/heads/a` for `refs/heads/a/b`) or a directory
  of other refs sits at it. Before, the read failed with a `Not a
  directory` or `Is a directory` I/O error. A listing under a prefix that
  names a ref file is empty instead of an error. Other read failures are
  still errors.
- `kit serve` names its limit when a session sends more than 10,000 frames,
  and SPEC-TRANSPORT §4.4 states what fits: over ssh an unchanged fetch costs
  one frame plus at least two per branch, so one session fetches at most
  4,999 branches.
- An S3 `list_refs` fails when it cannot read a listed ref. Before, a ref
  whose read returned an error status such as 403 or 500, or a body that is
  not a canonical ref wire, was left out of the listing, so a fetch treated
  the branch as absent. A ref that returns 404 is still left out: it was
  deleted after the page was listed.
- `kit push` and `kit push --force-with-lease` fail as a non-fast-forward,
  before they upload anything, when the remote head they read differs from
  their lease. They used to plan against that head and condition the head
  write on the lease. If the head then moved back to the lease while another
  push reset the packmap chain, the push could land a head whose chain lacks
  objects it needs, and fetches and clones of the branch then failed with a
  missing object. This affected every remote. A push whose earlier attempt
  already landed still succeeds and writes nothing (SPEC-TRANSPORT §7).
  Because push reads the head before its first upload, a push without write
  permission whose history does not fast-forward the branch now fails as a
  non-fast-forward.
- A failed save no longer wedges a paused rebase. Each state file is staged
  in a synced temporary file and replaced whole, and the files are staged
  before any is replaced, so a full disk leaves the previous state intact.
  Before, a save could leave `head-name`, `orig-head`, `todo` or `actions`
  empty, and `kit rebase --continue`, `--abort` and a new rebase all failed
  until `.kit/rebase-apply` was removed by hand. A rebase whose first save
  fails removes the empty state directory it created. `read_state` also
  rejects an empty `head-name` as invalid state.
- `kit trust add` and `kit trust remove` no longer empty the trust catalog
  when a write fails. They write a synced temporary file and replace the
  catalog whole. The catalog keeps its permissions, and a catalog that is a
  symlink, dangling or not, stays a symlink.

## [0.7.3] - 2026-11-08

### Fixed

- An interrupted pull resumes its worktree restore on the next pull. Recovery
  refuses to overwrite local work and reports when it completes the pull.
- Blame caps its LCS comparison table at 64 MiB after trimming the common
  prefix. Larger comparisons use the bounded line diff search. Reassembly,
  line buffers, and attribution memory still grow with file size.
- Mutation testing of changed lines uses paths relative to the Rust workspace.
- Apple release archives build on macos-26.

## [0.7.2] - 2026-11-06

### Security

- `PackReader::read` limits the bytes it decodes from a pack to 32,768 times
  the pack size, with a floor of 2 GiB and the old 16 GiB as the ceiling.
  Before, a pack of a few kilobytes could force 16 GiB of decompression.
  Real packs expand 2 to 4 times, and an honest pack of deltas of small files
  expands at most about 12,000 times.
- A zstd entry is checked against its claimed decompressed size before the
  reader reserves a buffer for it. The blocks of the frame must be able to
  decode to the claim. Before, a 15-byte entry could make the reader reserve
  1 GiB.

### Fixed

- The search of the line diff behind `diff`, `show`, `format-patch`, `add -p`
  and the text merge now uses about 64 MiB at most, whatever the input. It stops
  at 4096 line edits. Before, its memory grew with edits times lines, so
  rewriting a 1 MiB text file with 80-byte lines cost about 10 GiB. Output is
  unchanged up to the limit. Past it, a diff keeps the best alignment that the
  search reached and reports the rest as replaced, and a text merge reports a
  conflict. The line tables and output of a diff still grow with the file.
- The text merge reports a conflict for a single blob above the 1 MiB chunk
  threshold, the same as for a chunked file.

## [0.7.1] - 2026-11-04

### Added

- kit-wasm is published to npm as `@officialunofficial/kit-wasm`. The release
  workflow builds the package with `scripts/wasm-package.sh` and publishes it
  with npm trusted publishing.

## [0.7.0] - 2026-11-04

### Security

- The decoders of the range disclosure bundle, the pack list node and the
  closure manifest reserve memory for a list in proportion to the input,
  not to the declared length. Before, about 1 MB of input could reserve
  about 96 MB. Accepted and rejected inputs do not change.
- `PackDecodeCursor` no longer keeps a record for every frame of a pack. It
  held about 190 bytes for each 5-byte frame, so a 50 MB pack of empty frames
  pinned 1.9 GB before the first entry was decoded. The cursor now keeps its
  position and parses each frame when `resume` reaches it, and it keeps only
  the decompressed payload of a `0x03` or `0x04` frame, in a 24-byte slot. A
  pack of empty raw frames adds no allocation. `decode_entries_with` runs on
  the cursor and gets the same bound. Errors, their order and the wire format
  do not change.

### Added

- `PackEntries` implements `Clone`.

### Changed

- **Breaking:** a multi-leaf proof requires strictly ascending positions.
  The builders (`build_tree_entries_multi_proof`,
  `build_chunks_multi_proof`) and the verifiers (`verify_tree_entries_multi`,
  `verify_chunks_multi`) read the positions in input order and reject a
  position that is lower than the one before it with the new variant
  `MerkleError::UnsortedPosition`. Before, they sorted the positions. This
  matches the Commonware BMT, so both sides accept the same inputs.
  A position equal to the one before it is `DuplicatePosition`, and a repeat
  that is not adjacent is `UnsortedPosition`. The checks run in input order,
  so an input with more than one fault can report a different error than in
  0.6.0: on nine leaves, the verifiers give `DuplicatePosition(4)` for
  `[4, 4, 9]`, not `PositionOutOfRange(9)`. Proof bytes, roots and ids do
  not change (SPEC-MERKLE-OBJECTS §5.4).
- The `history-mmr` feature of `kit-core` builds the Commonware storage and
  cryptography crates without their `std` feature. The normal dependency graph
  of the feature drops from 364 to 135 crates. The deterministic runtime, the
  zstd 0.13 library, `blst` and an HTTP server crate no longer build with it.
  Roots, proofs and ids do not change.
- Commonware 2026.10.0 states AVX2, BMI2 and ADX as its supported x86-64
  floor and tests only at or above it. This corrects the 0.6.0 note on that
  floor. No Commonware code that kit builds checks for these features or needs
  them: their SIMD paths and the BLAKE3 code that kit uses detect the CPU
  features at run time. Kit sets no CPU floor of its own.

## [0.6.0] - 2026-11-04

### Security

- Every Ed25519 check uses one acceptance predicate (SPEC-SIGNING §1):
  canonical, non-small-order `A` and `R`, canonical `s`, and the cofactored
  equation. Commits, tags, attestations, write grants, URL tokens and auth
  envelopes all call `kit_core::sign::verify_ed25519`. Before, fetch used a
  batch check that accepted some torsion-padded signatures that `kit verify`
  rejected, and the transfer envelope test used the loose RFC 8032 check.
- Decoders bound every allocation and all decode work on hostile objects,
  packs, ignore files, refs and remote listings.
- Tree entry names reject `:` and the NTFS 8.3 aliases `kit~N` and `git~N`
  on every platform (SPEC-OBJECTS §4.1). A symlink target that escapes
  the working tree is refused.
- Git import checks object kinds, parents and hashes.
- Terminal control characters in remote text and messages are escaped.
- Signer PINs are wiped after use, and the signer process gets a limited
  environment.
- Release builds remap build paths, and CI checks that the release build
  reproduces.

### Added

- `kit_core::write_auth::inspect_headers` checks the header counts of a
  signed request (SPEC-TRANSPORT-CONNECT §7.1). It rejects a repeated
  envelope header and a missing one.
- `kit_core::write_auth::replay::classify_replay` and `storable_rejection`
  map a signed-write replay record to an outcome and decide which refusals
  a server may store.
- The `kit-wasm` crate wraps the byte-format and crypto paths of `kit-core`
  and `kit-attest` for the browser. It is not published to crates.io.
- A `libkit` usage guide and an example that `cargo test` builds.

### Changed

- The Commonware crates move to 2026.10.0. History roots (`history-mmr`)
  now bind the MMB family and bagging tags (SPEC-HISTORY-PROOF §2.3), so
  every root changes. Ancestry snapshots use format 2. A format 1 snapshot
  still loads with its root recomputed, and the next tip move rewrites it.
  Descriptors and proofs from an earlier kit do not verify against the new
  roots. `history::InclusionProof` aliases the 2026.10.0 proof type.
- Upstream Commonware 2026.10.0 assumes AVX2, BMI2 and ADX on x86-64
  (Intel Broadwell, AMD Zen or newer).
- The verification equation is cofactored. A signature whose `R` or `A`
  carries a torsion component, which only the key holder can make, now
  verifies.
- Clone, pull and fetch check signatures with
  `kit_core::sign::verify_ed25519_batch`, which accepts exactly what the
  single check accepts. Its weights come fresh from the operating system.
  The `batch-verify` feature of `kit-core` and `kit_core::sign::verify_batch`
  are removed.
- The disclosure proof variants are now `RangeProof::{Kdpb, Kdsp}` and
  `RangeProofKind::{Kdpb, Kdsp}`. The wire bytes do not change.
- `KitError` and `IgnoreError` have new variants for the new refusals.

## [0.5.0] - 2026-10-28

### Added

- The `kit` command-line tool and the `kit-*` library crates.
- The `libkit` crate. It gives programs the same typed operations that the
  `kit` command runs: history, working tree, merge, rebase, remotes, grants,
  transfer, keys, attestation and git interop.
- The installer `install.sh`, served from `kit.storage`. It requires a cosign
  signature check by default.
- The release workflow `release.yml`. It signs each archive with cosign
  keyless signing, adds SLSA build provenance, and publishes a CycloneDX SBOM.
