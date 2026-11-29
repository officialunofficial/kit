---
spec: SPEC-WORKTREE
version: 1
status: draft-normative
audience: implementers of repository layout, discovery, and gc
---

# SPEC-WORKTREE &mdash; linked working trees

Status: **Normative** for the state/locking/discovery model specified
here; **Draft** because §5 lists what this document leaves out.
Scope: the common-dir / per-worktree state split, the linked-tree
pointer-file format, the `worktrees/` registry, repository discovery,
cross-worktree locking, and gc root-collection semantics.

Reference implementation: `kit-core/src/layout.rs` (the
`RepoLayout` type is the single path-resolution authority; every
repo-state API takes it).

---

## 1. State classification

Every piece of repository state under `.kit/` belongs to exactly one
of two classes:

| Class | Contents |
|---|---|
| **common dir** (shared by all trees) | `objects/`, `format`, `refs/` (`heads`, `tags`, `remotes`), `shallow`, `config`, `keys/`, `history/`, `history-v1/`, `recovery-log`, `attestations/`, `applied-packs/`, `upload-parts/`, `git/`, `sparse/`, `worktrees/`, `refs-history-<branch>.lock`, `refs-<ref>.lock`, `worktrees.lock`, `config.lock`, `recovery-log.lock`, `serve.lock` (SPEC-CONCURRENCY §2) |
| **worktree state dir** (private to one tree) | `HEAD`, `PREVIOUS_HEAD`, `HEAD_HISTORY`, `index`, `PULL_HEAD`, `ORIG_HEAD`, `MERGE_HEAD`/`MERGE_MSG`, `CHERRY_PICK_HEAD`/`CHERRY_PICK_MSG`, `REVERT_HEAD`/`REVERT_MSG`, `kit-conflicts`, `KIT_OP_RESULT`, `rebase-apply/`, `bisect`, `stash`, `sparse-checkout`, `worktree.lock`, `locked` |

`PREVIOUS_HEAD` holds only the previous HEAD selected by checkout or switch.
It uses HEAD encoding: `ref: refs/heads/<branch>\n` or a lowercase commit id
followed by a newline. It is replaced atomically under the worktree lock
only when checkout or switch changes HEAD. It has no version.
Switch reports no previous branch for a missing, unreadable or malformed file.

`HEAD_HISTORY` holds the last 16 previous HEADs of the tree, one per line in
the HEAD encoding above, oldest first. When checkout or switch changes HEAD,
it reads the record, appends the old HEAD, drops the oldest lines past 16,
and replaces the file atomically under the worktree lock, then writes
`PREVIOUS_HEAD` as before. `@{-N}`, for N from 1 to 16, names line N counted
from the end; N past the record is an error.

A reader:

- ignores a last line with no newline, as a torn write;
- refuses a file with more than 16 complete lines, or with a complete line
  that is not in the HEAD encoding, with an error and no guess;
- reads a missing `HEAD_HISTORY` as the one entry in `PREVIOUS_HEAD`, or as
  empty when that file is missing too, so a tree that an older kit used keeps
  `@{-1}`;
- trusts the record only when its last line equals `PREVIOUS_HEAD`. An older
  kit writes only `PREVIOUS_HEAD`, so a record whose last line differs is
  stale and reads as the one entry in `PREVIOUS_HEAD`.

The file is capped at 64 KiB. A detached HEAD is recorded by commit id, and
gc keeps each recorded commit (SPEC-GC).
Gc refuses unreadable or malformed state rather than dropping a possible root. It belongs
to one worktree, is not cloned or transferred, and is removed with that
worktree's state. A valid detached id is a gc root.

`PULL_HEAD` is exactly 130 bytes: the target commit in canonical ref encoding
(64 lowercase hex digits and LF), then the pre-pull tree in the same encoding.
The tree matches the clean index proven by the restore safety check. The writer
stores that tree and atomically persists and syncs the marker before moving
the branch or HEAD. Every other marker shape, including a single ref, fails
closed. The `pull_state` golden vector pins both fields and their order.
The target and pre-pull tree are GC roots while the marker exists. A following pull rejects
detached HEAD before touching files. It discards a well-formed marker when
neither HEAD nor the selected branch tip names it, because restore cannot
have started in that state. Corrupt markers fail closed. A `reset` that
resets the index (every mode but `--soft`) removes the marker, because the
index then follows HEAD.

Before recovery, the current index tree must equal the recorded pre-pull tree
or the target tree. Otherwise recovery refuses before changing files, HEAD,
the index or the marker. Staging files after an interruption cannot redefine
the baseline. Each tracked or target path must then match the recorded pre-pull
tree or the target tree, including its mode or absence. A path that matches
neither causes refusal before any file, HEAD or index write; the marker stays.
Untracked paths outside the target must stay on disk. The current clean
restore cannot preserve arbitrary untracked paths, so recovery refuses when
it would remove one; it preserves the ignore files and ignored paths under
the ordinary restore rules. An untracked regular file named exactly
`.kit-restore-tmp.<digits>.<digits>` is an interrupted restore temporary file
and may be swept. Both numeric fields are nonempty ASCII digits. The name does
not contain the name of the file being restored, so it fits any directory
that holds the restored file. On Linux a restore writes a new file through an
unnamed `O_TMPFILE` file and links it into place once its bytes are written,
so an interrupted write of a new name leaves no file at all. On other Unix
systems a restore creates a new name in place, as git does, so an
interrupted write of a new name can leave a partly written file there;
recovery then refuses for that path, as for any path that matches neither
tree. A name that already exists still takes a temporary name and a rename. Regular files,
from one directory or several, may be written on several threads at once;
each file is still published whole, and an interrupted restore leaves the same kinds of
names. Directories,
symlinks and other names do not qualify. A tracked path is never exempted as a temporary file. Recovery accepts a mixture of old and already
restored target entries and aligns the index after the restore succeeds.
It finishes a branch write already at the marker, even if HEAD still names
an unborn branch absent on the remote. A later remote advance can then land
through the ordinary fast-forward and restore checks. With no remote branches,
a pending marker causes refusal instead of an up-to-date result.

A marker that names HEAD marks a restore that may not have reached the index.
While it does, a commit refuses if the index still holds the pre-pull entry at
a path that the pull changed: the same object id and mode as the pre-pull tree
at a path that the target modified or removed, or no entry at a path that the
target added. Staging other paths does not lift the refusal. An index that
holds the target's entries, as after a finished restore or `reset --hard`, does
not trigger it, until the user stages a pre-pull version of a changed path;
then the user removes the marker, as no command but a pull clears it.
`status` warns while it holds. The check reads the trees and
the index and writes nothing.

A fast-forward that finds no marker restores only the entries whose mode or
object id differ from the tree of HEAD: its restore safety check has proved
that the worktree and the index equal that tree. A restore that finishes a
marker writes every entry.

The marker is removed and its directory synced after the restore and index
write succeed, or after an error rolls the branch and HEAD back successfully.
This recovers a killed process, not power loss: worktree file writes are not
flushed before marker removal. The marker composes two existing ref encodings; it changes no object bytes.

In the classic single-worktree layout both directories are the same
`<root>/.kit/`; the two-directory model is byte-identical there.

Divergences from git, both deliberate:

- **`shallow` is shared** (git: per-repo too, listed here because it is
  per-worktree-adjacent in some git docs): it constrains the one object
  graph every tree reads.
- **The stash is per-worktree.** git's stash is a shared ref
  (`refs/stash`); kit's is a worktree-state manifest, and
  specifies tree-local stash semantics (`stash` in a linked tree never
  touches a sibling's entries).

Relative signing-key paths in config (`.kit/keys/…`) resolve their
`.kit/` prefix against the **common dir**, so every tree signs with
the one shared repo key store.

The disposable **applied-packs/.heads/** subdirectory stores native fetch
checkpoints shared with the object store and remote-tracking refs. Each cache
key binds the remote, branch, repository identity, and origin. A checkpoint
follows verified object application and durable tracking publication under the
existing worktree lock. It is never a GC root. Its advisory format and recovery
rules are documented in the [sync README](../../rust/crates/kit-sync/README.md#incremental-fetch-checkpoints).
No wire, ref, or authoritative repository format changes.

## 2. On-disk model

```
<main>/.kit/                       # common dir
  worktrees/<id>/                   # one per linked tree (the registry)
    commondir                       # path to the common dir
    kitdir                         # abs path of the tree's pointer file
    HEAD, index, ORIG_HEAD, ...     # that tree's per-worktree state
<linked-tree>/.kit                 # pointer FILE (not a directory)
```

### 2.1 Pointer file

A linked tree's `.kit` is a regular file containing exactly one line:

```
kitdir: <path>\n
```

- `<path>` names the tree's state dir; absolute, or relative to the
  linked tree root.
- UTF-8, LF-terminated (a trailing CR before the LF is tolerated and
  stripped), no second line, at most **4096 bytes**
  (`MAX_POINTER_FILE_BYTES`).
- MUST be a **regular file**. Readers MUST reject a symlinked pointer
  (likewise `commondir` and the back-pointer): the size cap is checked
  against the file itself, and following a hostile link (for example
  `.kit -> /dev/zero` in an untarred tree) would turn discovery into
  an unbounded read.
- Writers MUST produce the canonical form (prefix `kitdir: `, one
  trailing `\n`); `layout::write_pointer_file` is the single writer.

### 2.2 State-dir metadata files

- `commondir` &mdash; path from the state dir back to the common dir;
  absolute or relative to the state dir. `worktree add` writes
  `../..\n`. When ABSENT, readers MUST default to `../..` (the layout
  `worktree add` produces). Same single-line/size rules as the pointer
  file.
- `kitdir` &mdash; the absolute path of the linked tree's pointer file (the
  back-pointer `worktree prune` verifies). Same single-line/size rules.
- `locked` &mdash; optional. Its presence locks the tree. Its content is the
  reason: at most 1024 bytes of UTF-8 with no control character, possibly
  empty. A reader MUST treat any `locked` entry as a lock, even one that is
  not a small regular UTF-8 file. `worktree remove`, `move` and `prune`
  refuse a locked tree; `-f -f` overrides `remove` and `move`.

### 2.3 Worktree ids

The registry directory name `<id>` MUST match: non-empty, ≤ 255 bytes,
ASCII alphanumeric plus `.`, `_`, `-`, and not `.` or `..`
(`validate_worktree_id`). Ids derive from the target path's basename,
sanitized (invalid bytes → `-`) and uniquified git-style
(`name`, `name-1`, `name-2`, …).

## 3. Discovery

Given a working directory `W` (kit treats the invocation directory as
the worktree root; there is no upward search):

1. If `W/.kit` is a **directory** or **absent** → the single-worktree
   layout (`common dir = state dir = W/.kit`). Absence is not a
   discovery error; "not a repository" surfaces from the store open,
   unchanged from pre-worktree behavior.
2. If `W/.kit` is a **file** → parse it as a pointer file. Then:
   - the state dir is the pointer target (resolved against `W` if
     relative); it MUST exist and is canonicalized;
   - the common dir comes from `<state>/commondir` (default `../..`),
     resolved against the state dir, canonicalized; it MUST exist.
   - the state dir MUST be a registry entry of that common dir: its
     parent is `<common>/worktrees` and its name is a valid id;
   - its back-pointer (`kitdir`) MUST name `W/.kit`. A pointer file
     therefore cannot send kit into a repository that never registered
     the tree. `worktree repair` is the only reader that skips this
     step, because it exists to fix a stale back-pointer.
3. **Every failure in step 2 is fatal** (typed `DiscoverError`):
   malformed/oversized/non-UTF-8/multi-line pointer, dangling state
   dir, unreadable or dangling `commondir`, a state dir outside the
   registry, a missing or foreign back-pointer. A broken linked tree
   MUST NOT silently degrade to operating on some other directory.

A registry entry is **prunable** when its back-pointer is missing or
unreadable, its tree is gone, or the tree's pointer no longer names
that state dir (a moved or re-created tree MUST NOT be claimed by a
stale entry). `worktree list` reports prunable entries; only
`worktree prune` deletes them.

## 4. Semantics

### 4.1 Sharing

Linked trees share the object store and every common-dir source of
truth: refs, config, keys, history MMB, recovery log, attestations,
transport caches. An object written from any tree is immediately
visible to all; a ref moved from any tree moves for all.

### 4.2 Single writer per branch

A branch may be checked out in **at most one** worktree. `worktree
add`, `checkout`/`switch` (including `-b`/`-B`), `branch -d`/`-D`, and
`branch -m` MUST refuse (naming the holding tree) when the branch is
checked out in another tree. Rationale: branch moves flow through the
history-MMB ref-write path (SPEC-HISTORY-PROOF), which assumes one
writer per branch. Detached HEADs are unconstrained.

The guard reads sibling HEADs via the registry and MUST fail closed if
the registry cannot be enumerated.

### 4.3 Locks

This document originates the `worktree.lock`/`worktrees.lock` primitives
and their per-command holder details below; the total lock order across
*all* kit locks (including `refs-history-<branch>.lock` and the
file-transport's ref locks), and the enumeration of every writer, is
owned by SPEC-CONCURRENCY &mdash; see that document for the authoritative
order. This section states only the two locks this document defines and how the
commands specified here use them.

| Lock | Location | Guards |
|---|---|---|
| `worktree.lock` | each tree's state dir | that tree's worktree/index read-modify-write |
| `worktrees.lock` | common dir | registry mutations (`worktree add`/`remove`/`prune`) |

Per-command holders:

- gc takes the registry lock first (freezing the worktree set &mdash; a
  concurrent `worktree add` cannot register a tree between root
  collection and the sweep), then every tree's `worktree.lock` in
  deterministic order &mdash; main tree first, then registry ids ascending &mdash;
  and holds them all through the sweep.
- `checkout`/`switch` hold the registry lock across the
  branch-checked-out-elsewhere guard and the HEAD write, making
  §4.2's check-then-write atomic against racing checkouts and
  `worktree add`s; `branch -d`/`-m` do the same around their guard +
  ref mutation; `worktree add` re-verifies the guard after acquiring
  the registry lock.
- `worktree remove` holds the registry lock plus the condemned tree's
  own `worktree.lock` before deleting; `worktree prune` snapshots the
  registry only AFTER acquiring the registry lock (a pre-lock snapshot
  could condemn a mid-`add` entry).

Per-tree locking is insufficient to serialize two linked trees mutating the
same branch/tag/remote ref. Each ref mutation additionally takes the shared
full-ref guard specified in SPEC-CONCURRENCY §4, after any history guard.
Unconditional operations and deletes participate in this same order.

### 4.4 gc root collection

Shared sources are read once: the strict refs walk, attestations, and
the recovery log. Per-tree sources are unioned over the main tree and
**every** registry entry whose state dir exists &mdash; including prunable
entries (until `worktree prune` reaps a state dir, whatever it pins
stays pinned): HEAD, staging index, `ORIG_HEAD`, in-progress
merge/cherry-pick/revert/rebase state, conflict sidecars, and the
tree-local stash.

Fail closed: a registry enumeration error or an unreadable sibling
source aborts collection; gc never prunes on a partial view. The
applied-packs record is a redownload-avoidance cache and MUST NOT be a
root source; gc may delete it freely.
The `upload-parts/` receipt store is likewise a deletable cache and MUST NOT
be a GC root. It is distinct from `receipts/`, reserved for signed storage
receipts. Part upload resume works only while the push plan regenerates
the same pack bytes.

### 4.5 `worktree add` write ordering (crash safety)

1. state dir fully populated (`commondir`, `kitdir` back-pointer,
   `HEAD`) &mdash; before any pointer to it exists;
2. branch ref creation (new-branch form), through the history-recording
   ref path;
3. the tree: pointer file, then materialization via the shared
   checkout/restore path.

A crash between (1) and (3) leaves a prunable registry orphan, never a
live tree pointing at half-built state. `worktree remove` deletes the
tree before the state dir for the same reason.

### 4.6 Stash manifest

The `stash` file in a worktree state dir holds the stash stack. It is a
binary manifest. All integers are little-endian.

```text
magic   : 4 bytes   "KSTS"
count   : u32
entries : count entries, newest first
  commit_hash : 32 bytes
  parent_hash : 32 bytes
  timestamp   : u32   Unix seconds, saturating
  msg_len     : u16
  message     : msg_len bytes of UTF-8
```

`KSTS` is a protocol constant. No other magic, tag or domain-separation
value may equal it. A new stash is prepended, so the newest entry comes
first.

A writer MUST reject a message longer than 65535 bytes. A reader MUST
reject the file with an invalid-format error in each of these cases:

- the file is larger than 16 MiB (checked before the read);
- the file is shorter than the 8-byte header, or the magic differs;
- `count` times 70, the size of an entry with an empty message, is larger
  than the file;
- an entry is cut short, or a message is not valid UTF-8;
- bytes remain after the last entry.

A reader MUST NOT allocate from `count` before the `count` check passes.
Each `commit_hash` and `parent_hash` is a gc root (SPEC-GC).

The local stash index wrapper carries blobs `i` (serialized index) and `p`
(scope), plus tree `t` (staged content). The scope blob is exactly one byte:
`0` for a full stash and `1` for selected paths. Other values or a missing
marker refuse apply and pop. Full stashes retain the whole-worktree restore
guard; selected stashes guard only their saved paths. The wrapper that kit
0.8 wrote has only `i` and `t`, with no scope blob. A reader MUST read that
exact shape as a full stash, since 0.8 had no selected stashes. A wrapper of
any other shape is refused.

Reference implementation: `kit-core/src/ops/stash.rs`
(`serialize_list`, `deserialize_list`). The uniqueness test in
`kit-core/tests/unique_tags.rs` covers the `KSTS` constant.

### 4.7 `worktree move`, `lock`, `unlock` and `repair`

All four hold the registry lock. `lock` and `unlock` write and remove the
`locked` file (§2.2) and refuse the main tree. `lock` refuses a tree that is
locked, and `unlock` one that is not.

`move` refuses the main tree, the tree of the caller, a locked tree (unless
forced twice) and a tree whose directory is gone. The destination MUST NOT
exist, not even as a dangling link, MUST have no `..` component, MUST have an
existing parent directory and MUST NOT lie inside a tree of the repository.
`move` takes the `worktree.lock` of the tree, renames the directory, rewrites
the back-pointer atomically, then rewrites the pointer file. If the
back-pointer write fails, the rename is undone. A crash after the rename leaves
a prunable entry that `worktree repair <path>` fixes.

`repair <path>` reads the pointer file of the tree at `<path>` and refuses it
unless its state dir is a direct child of this repository's registry. Then it
rewrites the back-pointer to name `<path>/.kit`. `repair` with no path rewrites
the pointer file of each prunable entry whose tree directory exists, and
leaves a `.kit` that is a directory, a link, or a pointer to a live state dir.

## 5. Out of scope (v1)

Submodule interplay
(submodules are a non-goal), and sharing a repository between kit
versions with and without worktree support while linked trees exist.

## 6. Test anchors

- `kit-core/src/layout.rs` unit tests: accessor/classification
  goldens, discovery fail-closed matrix, pointer-file golden bytes,
  id grammar.
- `kit-bin/tests/layout_baseline_pin.rs`: the single-worktree `.kit`
  shape is a compatibility surface; it must never drift.
- `kit-core/src/ops/stash.rs` unit tests: manifest round-trip, short
  data, bad magic, oversized `count` and trailing bytes.
- `kit-bin/tests/linked_worktree_discovery.rs`,
  `worktree_command.rs`, `worktree_gc_cross_tree.rs`: shared-store,
  tree-locality, guard, gc-survival, and lock-contention behavior
  through the real binary.
