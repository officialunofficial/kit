# kit &mdash; CLI reference

Short user-facing reference for the `kit` command. For wire-format
details see the spec docs in this directory (SPEC-OBJECTS, SPEC-INDEX,
SPEC-REFS, SPEC-PACKFILE, SPEC-TRANSPORT, SPEC-SIGNING, SPEC-FASTCDC,
SSH-SECURITY).

## Quick start

```sh
kit init                          # create .kit/ in the current directory
kit keygen                        # generate an Ed25519 signing key
echo hello > README.md
kit add README.md
kit commit -m "first commit"
kit log
```

Commits are signed with your Ed25519 key and stored locally. Your author
Identity is automatically derived from your signing key's public key &mdash;
no config needed.

## Global flags

These are parsed **before** the subcommand (so they apply to repo
discovery too), like git:

- `kit -C <path> <command>` &mdash; run as if `kit` were started in `<path>`.
  Repeatable; relative paths resolve against the prior `-C` (git semantics).
- `kit -c <key>=<value> <command>` &mdash; set a config value for this one
  invocation. It is applied to the **effective** config only (never written
  to disk) and flows through the same enforcement as a per-repo config
  file: security-sensitive keys (`user.identity`, signing/transport trust &mdash;
  the `REPO_FORBIDDEN_KEYS` set) are **refused** with a warning. So `-c` cannot spoof the signed
  author or redirect trust; use it for repo-safe keys (for example,
  `-c default_branch=trunk`).

`--git-dir`, `--work-tree`, and `--exec-path` are **non-goals** &mdash; kit uses
the `.kit/` marker and has no split work-tree / exec-path model.

## Subcommand reference

Working-tree commands:

- `kit init [-q] [--chunker <chunker>] [<dir>]` &mdash; create a new
  repository in `.kit/`, in the current directory or in `<dir>`. kit
  creates a missing `<dir>`, nested levels included. It refuses a `<dir>`
  that is a symlink or a file (exit `73`) and a directory that holds a
  repository already (exit `1`). `-q`/`--quiet` drops the success line and
  never an error. `--chunker` picks how large files are cut into chunks:
  `fastcdc-v2` (the default) or `fastcdc-v1`, which kit 0.12 and older
  write. Any other value is a usage error (exit `64`). See `kit config
  chunker`.
- `kit add [-A|-u] [-f] [-n] [-p] <path>...` / `kit add .` &mdash; stage files for the
  next commit. Multiple pathspecs may be given. `.` stages every non-ignored
  file under the current directory. `-A`/`--all` stages every change in
  the worktree including deletions of tracked files (takes no path
  arguments). `-u`/`--update` restages only already-tracked files &mdash;
  updating modified ones and recording deletions &mdash; without adding
  untracked paths (takes no path arguments). `-A` and `-u` are mutually
  exclusive. An explicitly-named path that is ignored (by
  `.gitignore`/`.kitignore`) is refused unless `-f`/`--force` is given
  (git parity); already-tracked paths are never subject to ignore.
  A file up to 128 GiB is hashed by streaming it, so memory grows only by
  a few copies of a 40-byte entry for each chunk; a larger file is refused. `-p`/`--patch` interactively presents each hunk between the staged (or
  HEAD) blob and the worktree file and stages only the accepted ones &mdash;
  per hunk: `y` stage, `n` skip, `a` stage this and all later hunks, `d`
  skip this and all later hunks, `q` quit (keeping hunks already chosen).
  It requires explicit path arguments, is incompatible with `-A`/`-u`,
  and operates on regular text files only: a binary file is **skipped**
  with a message (the command still succeeds), and symlinks/directories
  are **refused**. An explicitly-named ignored path is refused unless
  `-f`/`--force` (like plain `add`); a path that escapes the repo through
  a symlinked parent is refused. The hunk view and prompts go to stderr;
  `s` (split) and `e` (manual edit) are follow-ups. `-n`/`--dry-run` prints
  `add '<path>'` for each file that would be staged or updated and
  `remove '<path>'` for each deletion that `-A` would record. It changes no
  index and writes no object, and it keeps no object in memory, however large
  the file is. It is incompatible with `-p` and `-u`. A binary file is skipped
  by `-p` after a read of its first bytes, however large it is. A text file
  above the in-memory limit (1 GiB) is refused with exit `66`, and so is a
  staged text blob above it.
- `kit rm [--cached] [-r|--recursive] [-f|--force] <path>...` &mdash; remove
  paths and stage the deletion for the next commit. By default this
  **deletes the worktree file(s)** and stages the removal; now-empty
  parent directories are pruned. Multiple pathspecs are accepted.
  - `--cached` &mdash; stage the removal only, leaving the worktree file(s)
    on disk (the historical kit behavior).
  - `-r`/`--recursive` &mdash; required to remove a directory and everything
    under it; without it, a directory pathspec is refused.
  - `-f`/`--force` &mdash; remove worktree files even when their content has
    diverged from the staged blob. Without `--force`, `rm` refuses to
    destroy a locally-modified tracked file (a dirty-worktree guard in
    the spirit of the restore guards); use `--cached` to keep the
    file or `--force` to discard the local changes.
- `kit mv [-f|--force] <source>... <dest>` &mdash; move or rename a tracked
  path and stage the change. `mv <src> <dst>` renames `src` to `dst`, or
  moves it into `dst` when `dst` is an existing directory; with more than
  one source, `<dest>` must be an existing directory. The worktree file is
  moved and the index updated (the source staged as removed, the
  destination staged with the source's blob and mode &mdash; content is
  unchanged, so the existing object is reused). Because the blob keeps the
  same content id at the new path, `kit status` / `kit diff` detect the
  move as an exact rename and report git's `R` by default; `--no-renames`
  shows the underlying deletion plus addition instead.
  - `-f`/`--force` &mdash; overwrite an existing destination. Without it, `mv`
    refuses to clobber an existing path (matching git's `mv` guard) &mdash; a
    kit data-loss guard; a dangling symlink at the destination counts as
    existing (git refuses that too). A missing or untracked source is
    refused. All sources are validated before any move, so a bad source in
    a batch never leaves the worktree half-moved. As a kit safety
    divergence, a destination that escapes the repository through a
    symlinked parent directory is refused (git would silently follow it).
  - **Directory sources** are supported: `mv dir newdir` renames the
    directory, and `mv dir existing-dir/` moves it *into* the target
    (becoming `existing-dir/dir`). The directory is renamed in a single
    filesystem operation, so untracked files inside it travel with it
    (exactly like `git mv`), and every tracked file beneath it is restaged
    at its new path (each a delete plus add, per the no-rename-detection note
    above). The repo-escape and validate-before-move guards all apply.
    A directory move **refuses a pre-existing destination even with `-f`**
    (recursively removing it would strand its tracked files in the index and
    delete untracked ones &mdash; git won't clobber a directory with `mv` either),
    rejects **overlapping sources** up front (`mv dir dir/file <dest>`), and
    refuses moving a directory into itself.
- `kit status [--porcelain[=v1|v2]] [-s|--short] [-z] [--find-renames[=<n>]|--no-renames]` &mdash; show staged and
  unstaged changes. Default-mode prose (banner plus section headers plus per-file
  lines) goes to **stderr**; stdout is reserved for machine output.
  `-s`/`--short` is an alias for `--porcelain=v1`; both select the same
  renderer. Porcelain emits one entry per line in `git status --porcelain=v1`
  format (`XY <path>`, with kit's `T` for `ModeChanged` as the only
  non-git extension). `--porcelain=v2` selects git's richer per-path
  format &mdash; `1 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>` for tracked
  changes (octal modes; full 64-hex BLAKE3 object ids; `<sub>` always
  `N...`), `2 <XY> ... R<score> <path>\t<orig>` for a staged rename and
  `? <path>` for untracked &mdash; with no `--branch` header lines. Paths with special bytes are **C-style quoted**
  (matching git's default `core.quotePath`). `-z` (which implies
  porcelain) NUL-terminates records and emits **raw, unquoted** paths &mdash;
  the round-trip-safe form for paths containing newlines or other special
  bytes. Check the exit code first. Empty porcelain output means clean
  only on success. Status hashes untracked files to report object IDs to
  library callers, so an unreadable file can fail the command.
  A staged deletion and a staged addition
  pair into a rename with the same similarity detection as `kit diff`
  (default 50%); `--find-renames=<n>` sets the threshold and `--no-renames`
  turns it off.
- `kit diff [--staged|--cached] [--name-only|--name-status|--stat] [--merge-base] [-w|-b] [-U<n>] [-z] [-M[<n>]|--find-renames[=<n>]|--no-renames] [-l<n>] [<rev> [<rev>] | <a>..<b> | <a>...<b>] [<path>...]`
  &mdash; show changes as a unified patch. With no arguments, compares the HEAD
  tree to a fresh worktree snapshot. `--staged` (alias `--cached`) compares
  the HEAD tree to the staged index tree &mdash; the change `kit commit`
  would record. A single revision compares that revision against the
  worktree; two revisions (or an `<a>..<b>` range) diff the two
  resolved trees directly; a symmetric `<a>...<b>` range diffs the
  **merge base** of `a` and `b` against `b` (git semantics). `--merge-base`
  is the flag spelling of that symmetric range: with two revisions it
  diffs `merge-base(a, b)` against `b`, and with one revision it diffs
  `merge-base(<rev>, HEAD)` against the worktree (like `git diff
  --merge-base`). The merge base walk reads every commit of both
  histories; one that is missing, corrupt or not a commit fails the diff
  with exit `65`, an error that names it and nothing on stdout. Revisions may be refs, commit hashes, short
  hashes, or `HEAD~n` (a raw 64-hex tree hash also works, since it
  resolves to itself). Any remaining positional arguments are pathspecs
  that limit the output to entries at or below them. The default output is a
  git-shaped unified diff: a `diff --git a/<path> b/<path>` header per changed
  path (with `new file mode`/`deleted file mode`/`old mode`/`new mode` lines,
  an `index <old>..<new> <mode>` line, and `--- a/<p>`/`+++ b/<p>` using
  `/dev/null` for adds/deletes) followed by `@@`-delimited hunks (or
  `Binary files … differ` for non-text blobs). The hunk algorithm is the
  Myers diff with git's change-compaction, so the output **byte-matches
  `git diff`** apart from the abbreviated `index` ids, which are BLAKE3
  prefixes rather than SHA-1 (git's optional indent heuristic is not
  applied). The search for a minimal diff stops at 4096 line edits, which
  keeps its memory near 64 MiB. Past that, `diff` and `show` keep the best
  alignment that the search reached, and report the rest as replaced.
  Such a patch still applies, but it can be larger than git's.
  A binary pair of stored blobs prints `Binary files … differ` after a read of
  the first bytes of each side, however large the blobs are. A stored text
  blob above the in-memory limit (1 GiB) fails the diff with exit `66` before
  any header is printed, as does a worktree file above the limit. `kit show`
  and `kit status` exit `66` for the same cases.
  `--name-only` instead lists one changed path per line; `--name-status`
  prefixes each with a status letter (`A`/`D`/`M`; `T` marks a kit mode
  change). `--stat` shows a diffstat: one `<name> | <count> <graph>` row
  per file (name column padded, `+`/`-` graph scaled to the terminal
  width like `git diff --stat`, honoring `COLUMNS`; default 80) followed
  by a ` N files changed, … insertions(+), … deletions(-)` summary; binary
  files render `Bin <old> -> <new> bytes`. In `--name-only`/`--name-status`
  /`--stat` modes special-byte paths are C-style quoted (git
  `core.quotePath`); `-z` instead NUL-terminates records and emits raw
  paths (in `--name-status -z` the status letter and path are each their
  own NUL-terminated field). `-z` is only valid with `--name-only` /
  `--name-status`.
  `--exit-code` exits 1 when there are differences (0 when none), still
  printing the patch; `--quiet` is the same but prints nothing &mdash; the CI
  idiom for "fail if the tree changed". `--color[=always|auto|never]`
  colorizes the patch (git's palette: bold metadata, cyan hunk headers,
  green additions, red deletions); the default `auto` colorizes only on a
  tty (honoring `NO_COLOR`/`CLICOLOR_FORCE`), and `--no-color` forces it
  off. (`status`, `log` and `branch` do not use color.)
  `-w`/`--ignore-all-space` ignores whitespace when comparing lines (a
  line that differs from its counterpart only in whitespace shows as
  unchanged context &mdash; like git); `-b`/`--ignore-space-change` is the
  weaker form, where differing *amounts* of whitespace compare equal but a
  line with whitespace where the other side has none still differs. `-w`
  wins if both are given. Either way the printed hunk lines show their own
  real (unmodified) bytes &mdash; only line *comparison* changes. `-U<n>` /
  `--unified=<n>` sets the number of unchanged context lines around each
  hunk (default 3, matching git's `-U3`).
  Rename detection is on by default, like git's `diff.renames`. A deleted
  file and an added file pair into one rename when their contents are at
  least 50% similar. The score is git's: content splits into lines (at most
  64 bytes each), and the score is the share of bytes in matching lines
  against the larger file. A text file's CR before LF does not count. The
  score depends only on the bytes, never on how either blob is chunked.
  Identical content pairs first, at 100%. Then a deleted file and an added
  file that are the only ones with their basename pair if they are at least
  halfway between the threshold and 100% similar. The rest pair best score
  first, and each file takes part in at most one rename. Only regular and
  executable files pair by similarity; a symlink pairs only when it is
  identical. `-M[<n>]` / `--find-renames[=<n>]` sets the threshold with
  git's grammar: `-M90%` is 90%, while digits without `%` are a decimal
  fraction, so `--find-renames=9` is 90% and `-M100` is 10%. `-M100%` keeps only
  identical content. `--no-renames` turns detection off. A rename prints
  `R<score>` in `--name-status` (`R090`), `old => new` in `--stat`
  (shortened to `dir/{a => b}` around a shared prefix or suffix), and
  `similarity index <n>%`, `rename from`, `rename to` and the hunks in the
  patch. When more than `-l<n>` (default 1000) squared pairs would need a
  score, kit keeps the identical-content renames, skips the similarity
  pass, and prints git's `exhaustive rename detection was skipped` warning
  on stderr; `-l0` removes the limit. Pathspecs filter the entries after
  detection, so a rename whose destination matches a pathspec still shows
  its source.
- `kit worktree add <path> [<commit-ish>]` / `list [--porcelain]` /
  `remove [--force] <path>` / `prune [--dry-run]` /
  `move [--force] <path> <new-path>` / `lock [--reason <text>] <path>` /
  `unlock <path>` / `repair [<path>...]` &mdash; manage linked working
  trees (git-worktree parity). Linked trees share the one object
  store and the shared refs; each tree keeps its own `HEAD`, index,
  in-progress-operation state, and stash (note: git shares the stash
  across worktrees; kit's stash is deliberately per-tree). `add` with no
  `<commit-ish>` creates a new branch named after the path's basename
  (refusing if it already exists); with a branch name it checks that
  branch out, and with any other revision the new tree starts on a
  detached HEAD. A branch may be checked out in at most one tree at a
  time &mdash; `worktree add`, `checkout`/`switch`, `branch -d`, and
  `branch -m` all refuse with `already checked out at '<path>'`, naming
  the holding tree (branch moves are single-writer by design; see
  SPEC-HISTORY-PROOF). `remove` refuses when the tree has local changes,
  untracked files, or an operation in progress unless `--force` is
  given, and never removes the main tree or the tree you are standing
  in. `prune` deletes registry entries whose tree has vanished
  (`--dry-run` previews) and keeps a locked entry. `lock` marks a tree, with
  an optional reason, and `list` shows it. `remove` and `move` refuse a
  locked tree unless `--force` is given twice. `move` renames the tree
  to a path that does not exist, whose parent does, with no `..` component
  and outside every tree. It refuses the main tree and the tree you are
  standing in. `repair <path>` fixes the back-pointer of a tree that was
  moved by hand; `repair` with no path rewrites a missing or broken pointer
  file. On-disk: a linked tree's `.kit` is a pointer
  *file* (`kitdir: <path>`) into the main repository's
  `.kit/worktrees/<id>/`. `kit gc` keeps what every tree reaches: it takes
  each tree's `HEAD`, index, stash and in-progress operation state as roots,
  together with the shared refs. If a tree's state cannot be read, gc stops
  before it removes anything and names the linked tree.
- `kit stash [save|push|list|pop|apply|drop|clear|show|branch] [--format=json]` &mdash;
  save/restore WIP
  changes. `push` is another name for `save`. `push -u` and
  `push --include-untracked` explicitly include non-ignored untracked files
  (kit also includes them by default). `push -a`/`--all` also saves the
  files the ignore rules match, such as build output, and removes them from
  the worktree; `pop` puts them back. `.kit/` and `.git/` are never saved.
  `-a` does not combine with paths (exit 64).
  `branch <name> [<stash>]` creates `<name>` at the commit the stash was
  made on, switches to it, then restores the entry with its staged state
  (as `pop --index` does) and drops it. It refuses an existing branch, an
  invalid name (exit 64) and a stash made before the first commit. The
  entry is dropped only after the restore succeeds; if the restore fails,
  the branch stays checked out and the entry stays on the stack.
  `push [--] <path>...` saves only the named files or directory prefixes,
  relative to the current directory, and leaves other worktree and index
  entries alone. Globs, pathspec magic, and paths containing `..` are not supported. Pop and apply
  restore only saved changes and refuse an existing untracked destination
  before writing anything, even when its bytes match the saved file.
  `apply` restores an entry without removing it; `clear` drops
  every entry. `pop`/`apply`/`drop`/`show` select an entry by index
  (default `0`), accepting either a bare `N` or the `stash@{N}` form
  printed by `stash list`. `pop`/`apply` accept `--index`, which also
  restores the **staged** state recorded when the stash was created (like
  `git stash pop --index`), not just the worktree changes. `save` records
  that staged snapshot as the stash commit's second parent (git-style
  `[HEAD, index]`) &mdash; no on-disk manifest change, and it stays gc-reachable
  through the stash commit. The snapshot is the **serialized index** (a blob
  in the index commit's wrapper tree, paired with a content subtree that
  keeps staged blobs gc-reachable). A `p` blob in that local wrapper holds
  one byte: `0` for a full stash or `1` for selected paths. Pop and apply
  require this marker; there is no compatibility reader for earlier entries.
  Full stashes keep the whole-worktree dirty guard; selected stashes check
  only saved paths. `--index` restores staged differences,
  **including staged deletions** (`kit rm`-staged) &mdash; which a tree could not
  encode.
  `--format=json` (a global flag, valid after any subcommand) emits a
  machine-readable result to stdout: on `list`, JSONL with keys `index`,
  `hash`, `message` (mirroring `branch --format=json`); on
  `save`/`pop`/`apply`/`drop`/`clear`, a single `{"ok":true,"kind":"…",
  ...}` object; on failure, `{"ok":false,"error":"…"}`.
- `kit sparse-checkout` &mdash; manage sparse checkout patterns.

History / commits:

- `kit commit [-a|--all] [--allow-empty] [--amend | --fixup <rev> | --squash <rev>] [--author <spec>]
  [-m <msg> | -F <file>] [--format=json]`
  &mdash; create
  a signed commit from the staging index. The index is built by `kit
  add` / `kit rm`; `commit` with an empty index is an error, except a first
  commit made with `--allow-empty`, which records an empty tree. A commit
  that has a parent does not need the flag: it accepts a tree equal to its
  parent's. Use `kit add .` to snapshot the whole worktree before committing. `-m` supplies
  the message inline; `-F`/`--file` reads it from `<file>` (like `git
  commit -F`), with `-` meaning standard input &mdash; `-m` and `-F` are
  mutually exclusive, and omitting both launches `$EDITOR`. `-a` / `--all`
  follows Git's tracked-only shortcut: it stages modified tracked files
  and tracked deletions before committing, but does not add untracked
  files. `kit commit -am <msg>` is accepted as shorthand for `-a -m
  <msg>`. `--author <spec>` overrides the recorded author Identity for
  this commit (highest precedence &mdash; above `user.identity` config and the
  signing-key-derived default). The `<spec>` grammar is `ed25519:<hex>`
  (32-byte public key), `did:key:<multibase>` (the multibase payload after
  `did:key:`, for example `did:key:z6Mk…`, stored verbatim &mdash; must be a non-empty
  printable-ASCII multibase string), or `opaque:<bytes>` (raw UTF-8); note
  this differs from the `user.identity` *config* grammar (which also accepts
  `mid:<N>` and raw encoded hex).
  The signature is always produced by your signing key regardless of the
  recorded author.
  `--amend` **replaces HEAD** instead of adding a new commit: the new
  commit re-uses HEAD's parent(s) as its own parent(s), takes its tree
  from the index, and is re-signed; the branch is moved to it and the
  canonical ancestry snapshot is updated when history proofs are enabled. Without `-m` the previous
  commit's message is reused (no editor is launched). The superseded
  commit is recorded in the recovery log so it stays recoverable, and is
  reclaimed by `kit gc` once it falls out of the retention window.
  `--fixup <rev>` makes a commit whose subject is `fixup! ` followed by
  the subject of `<rev>`, for `kit rebase --autosquash` to fold into
  `<rev>`. It opens no editor; text from `-m` or `-F` goes in the body,
  after a blank line. `--squash <rev>` makes the subject `squash! ` and
  the subject of `<rev>`. Its body comes from `-m` or `-F`, and without
  them `$EDITOR` opens on the subject. Both resolve `<rev>` through the
  revspec resolver and refuse a revision that is not a commit. They do
  not combine with each other or with `--amend`. Git's `--fixup=amend:`
  and `--fixup=reword:` forms are not supported.
  After `kit merge --no-commit` (or a merge you have just resolved),
  `commit` notices the recorded `MERGE_HEAD` and records a **two-parent
  merge commit** rather than an ordinary single-parent one.
  On success `commit` prints git's summary on stderr: `[<branch> <hash>]
  <subject>` (with `(root-commit)` for the first commit, `detached HEAD`
  when detached) followed by a diffstat and `create/delete mode` lines;
  `-q`/`--quiet` suppresses it. kit always signs commits and has no
  hooks. After the commit is durable, `commit` runs the due automatic
  local pack maintenance step (see `kit fetch`); it can take about 5
  seconds longer when one is due, and `gc.auto = false` turns it off.
  `--format=json` additionally emits one JSON object to stdout on success:
  `{"ok":true,"hash":"<64-hex>","branch":"<name>|null",
  "parents":["<64-hex>",...],"tree":"<64-hex>","subject":"...",
  "is_merge":<bool>,"is_root":<bool>}`.
- `kit log [--oneline] [--abbrev-commit] [--abbrev[=N]] [--format=json] [--author <pattern>]... [--grep <pattern>]... [-F] [-i] [--all-match] [--invert-grep] [--since <date>] [--until <date>] [--no-merges] [--first-parent] [-p | --stat] [--decorate] [--graph] [-n N] [--follow] [-L <start>,<end>:<file>]... [--all | <rev> | <A>..<B> | <A>...<B>] [[--] <path>...]` &mdash; show
  commit history. With no argument the walk starts at `HEAD`; an optional
  `<rev>` starts it there instead, a range `<A>..<B>` shows commits
  reachable from `B` but not from `A` (an empty side means `HEAD`, so `A..`
  is `A..HEAD` and `..B` is `HEAD..B`), and a symmetric range `<A>...<B>`
  shows commits reachable from `A` or `B` but not their common ancestors
  (the merge base). Commits are ordered
  reverse-chronologically with a topological tie-break (a parent never
  precedes a child) &mdash; git's `--date-order`, which matches git's default for
  linear and monotonic-timestamp history (it can differ only on merge DAGs
  with skewed/imported timestamps). The default format prints the **full commit message
  body**, indented by four spaces, and renders the timestamp as a stable
  UTC date in the form `YYYY-MM-DD HH:MM:SS +0000`. `--oneline` condenses
  each commit to `<abbrev-hex> <title>`. `--abbrev-commit` abbreviates the
  commit id in the default format too, and `--abbrev[=N]` sets the
  abbreviation length (bare `--abbrev` and `--oneline` default to 7; the
  length is clamped to `[4, 64]`). Note the abbreviated id is a BLAKE3
  prefix, so it is longer than a Git SHA-1 prefix of the same `N`.
  `--format=json` emits JSONL (one JSON
  object per commit, newest first) with keys `hash`, `parents`, `tree`,
  `author`, `timestamp`, `title`, `message`; the `timestamp` stays a raw
  Unix-seconds integer for machine consumption.
  `-p` (`--patch`) follows each commit with its unified diff against its
  first parent, and `--stat` with its diffstat. A root commit is diffed
  against an empty tree. The text is the text of `kit show`, and a merge
  commit shows its diff against the first parent, as `show` does. With
  `--oneline` the diff follows the one-line header directly. `-p` and
  `--stat` exclude each other and `--format=json`; each is a usage error
  (exit `64`). A blob that cannot be read ends the output with an error.
  `--all` starts the walk at `HEAD`, every local branch, every
  remote-tracking ref and every tag, each followed to its commit. A commit
  shows once, in the order above. A ref that ends at an object that is not a
  commit is left out. `--all` together with a revision or a range is a usage
  error (exit `64`).
  `--decorate` prints the refs that name a commit after its id, in
  parentheses: `commit <id> (HEAD -> main, tag: v1, origin/main)`, and
  `<id> (HEAD -> main, tag: v1, origin/main) <title>` with `--oneline`. The
  order is `HEAD`, the local branches, the tags, then the remote-tracking
  refs. A detached `HEAD` shows as `HEAD`. A commit that no ref names has no
  parentheses. kit reads the refs once. Each name prints with control
  characters escaped. `--decorate` with `--format=json` is a usage error
  (exit `64`), because the JSON record has a fixed set of keys.
  `--graph` draws the commit graph in the left margin: `*` for a commit, `|`
  for an open branch, `\` where a merge opens a branch and `/` where
  branches join. It works with the default and the `--oneline` format, and
  with `--all` and `--decorate`. A merge shows as `|\` on its own line below
  the commit, and each extra parent of an octopus merge adds a `\`. kit
  draws an edge only to a parent that the output shows, so a limit, a range
  or a filter leaves no open line. A history with more than 1024 open
  branches is an error (exit `65`). `--graph` with `-p`, `--stat` or
  `--format=json` is a usage error (exit `64`).
  `-L <start>,<end>:<file>` follows the history of a range of lines, as
  git does. The range takes the forms of `kit blame -L` and is read in the
  file at the starting revision; `<file>` is relative to the current
  directory. kit lists each commit that changes a line of the range, newest
  first, and follows the range back through each edit: the lines a commit
  adds leave the range, the lines they replaced join it in the parent, and
  an insertion or a deletion outside the range only shifts it. After a
  blank line, each commit shows a diff for each file of the range:
  `diff --git a/<file> b/<file>`, `--- a/<file>` (`--- /dev/null` when the
  commit creates the file), `+++ b/<file>`, then one hunk per range,
  `@@ -<p>,<n> +<t>,<m> @@`, with each line of the range as context, `-`
  or `+`. As in git, a change that spans two ranges of one file prints
  under the first one only. At a merge, if one parent leaves every range
  unchanged, kit follows that parent alone and hides the merge; otherwise
  it follows each parent and shows the merge without a diff. `-L` may
  repeat, for more ranges or more files; ranges that overlap or touch
  merge into one. It combines with `-n`, `--oneline`, `--abbrev`,
  `--decorate`, `--first-parent` and `--format=json`, where each record
  gains `hunks`, a list of
  `{"path","old_start","old_lines","new_start","new_lines","lines"}` with
  each line prefixed by ` `, `-` or `+`. `-p` changes nothing. `-L` takes
  at most one revision; with a range, `--all`, paths, `--follow`,
  `--stat`, `--graph`, `--author`, `--grep`, `--since`, `--until` or
  `--no-merges` it is a usage error (exit `64`). A file that does not
  exist at the revision, a range that starts past its end, and an argument
  without `:<file>` exit `64`.
  `--author <pattern>` and `--grep <pattern>` filter the walk by a regular
  expression, as git does, in the syntax of the Rust `regex` crate
  (`-E`/`--extended-regexp` is accepted and changes nothing). `--author`
  matches either the short display form (the `Author:` line) or the full
  `kind:hex`/`mid:N` form (`--format=json`'s `author` field); `--grep`
  matches the commit message (title plus body), with `^` and `$` at each
  line. Both repeat, and a commit passes when any of its patterns match;
  with `--all-match`, a commit must match every `--grep`. `--invert-grep`
  keeps the commits whose message does not pass the `--grep` patterns.
  `-F`/`--fixed-strings` takes every pattern literally, and
  `-i`/`--regexp-ignore-case` ignores case in both. An invalid pattern, or
  `--all-match` or `--invert-grep` without `--grep`, is a usage error
  (exit `64`). A pattern with no regex metacharacters matches as the
  substring it spells. `--since <date>`/`--until <date>` bound
  the commit timestamp; accepted forms are `@<unix-seconds>`,
  `now`/`today`/`yesterday`, `<N> <unit> ago`
  (second/minute/hour/day/week/month/year), `YYYY-MM-DD` (midnight UTC),
  and `YYYY-MM-DD HH:MM:SS` / `YYYY-MM-DDTHH:MM:SS[Z]` &mdash; a small, explicit
  grammar, not git's full natural-language `approxidate`. `--no-merges`
  hides merge commits (more than one parent) from the output without
  changing the walk; `--first-parent` is stronger &mdash; it follows only each
  commit's first parent, so a merged side branch never enters the walk at
  all. All of these filters apply **before** `-n <limit>`, so `-n` caps
  the filtered result, matching git.
  The selected graph and retained exclusion set share a 1,000,000-commit
  budget. Bounded range probes have a separate allowance. A walk that
  exceeds that budget fails without printing a partial answer. The merge base of `A...B` uses a separate bounded walk.
  Missing, corrupt or non-commit objects fail when inspected. Objects below
  a proven stopping boundary are not inspected. In a closed `A..B` range,
  where every selected path reaches `A`, ancestors of `A` stay unread.
  Range discovery may inspect commits beyond the output limit to prove a
  cut. It first probes up to 63 selected commits for the excluded endpoint,
  then up to 4,096 commits from both endpoints for a shared frontier. If
  neither proof succeeds, it uses the full exclusion walk.
  With `-n`, a linear or first-parent walk stops at the filtered limit.
  At a merge, it sorts the region above a shared unread frontier before
  continuing below that frontier. Separate roots or exclusion boundaries
  can require the full remaining graph to preserve the topological order.
  Paths after the revision limit the output to the commits that change
  them. A path is relative to the current directory and names a file or a
  directory. `.` at the top names the whole tree. A glob or pathspec magic
  (`*`, `?`, `[`, a leading `:`) is a usage error (exit `64`). Without `--`,
  each path must exist in the worktree and must not also name a revision; an
  argument that is both is an ambiguity error (exit `64`), as in git. After
  `--`, any path is accepted. kit compares each commit with its parents at
  the paths only, by tree entry id, so a subtree outside the paths is never
  read. A commit without parents shows when its tree holds one of the paths.
  A commit with one parent shows when an entry at one of the paths differs.
  A merge that matches one parent at the paths does not show, and the walk
  follows only that parent (the first such parent), as git's default
  history simplification does. A merge that matches no parent shows, and
  the walk follows every parent. With `--first-parent` only the first
  parent counts. `-p` and `--stat` show only the files at the paths.
  `--follow` takes exactly one file path and continues the walk under the
  old name when a commit renames the file. Rename detection is the
  similarity detection of `diff`, with the default 50%. The name changes
  when the walk prints the renaming commit, so on a history with merges the
  walk may follow the old name into a branch that never held the rename.
  `--follow` with no path or with more than one path is a usage error
  (exit `64`).
- `kit reflog [<ref>] [--format=json] [-n N]` &mdash; **read-only** view of a
  branch's first-parent ancestry. Defaults to the branch `HEAD` points at;
  detached `HEAD` needs an explicit `<ref>`. Walks newest-first, addressing each
  entry `<ref>@{N}` (`@{0}` is the current tip). With `--features history-mmr`,
  inclusion proofs are checked against the current canonical snapshot and its
  descriptor, which binds repository, branch, generation, tip, count and root.
  `--format=json` emits JSONL with keys `ref`, `selector`, `index`, `hash`,
  `title`, `ancestry_verified` (`true`/`false`/`null`). Superseded commits after
  amend/reset are outside this reachable chain; recovery records are separate.
- `kit reflog --recovery [<branch>] [--format=json] [-n N]` &mdash; **read-only**
  list of the recovery log: the commits that `commit --amend`, `reset`,
  `rebase` and `stash pop` replaced, newest record first. Each line is
  `<short id> recovery@{N}: <op> (<branch>): <subject>`, where `<op>` is
  `amend`, `reset`, `rebase` or `stash-pop`. A record without a branch, such
  as a detached `HEAD` or a stash, has no `(<branch>)`. A record whose commit
  is no longer in the store prints `(pruned)` in place of the subject. With
  `<branch>`, only that branch's records print, and each keeps its number in
  the full list. `-n` caps the lines. `--format=json` emits JSONL with keys
  `index`, `selector`, `hash`, `op`, `branch`, `time` (Unix seconds),
  `title` and `pruned`. A last line that a crash cut short is ignored, and any
  other malformed line is an error (exit `65`). The command writes nothing.
  `recovery@{N}` names the commit of the N-th record, counted from 0, in
  every revision argument, so `kit reset --hard recovery@{0}` undoes the last
  amend, reset or rebase (with the data-loss guard of `reset --hard`), and
  `kit switch -c rescue recovery@{1}` keeps an older one on a new branch.
  Suffix steps work after it, as in `recovery@{0}~1`. A number past the end
  of the log, a pruned record and a malformed number are errors. `kit gc`
  keeps every listed commit until its record expires (SPEC-GC, "Recovery
  log").
- `kit shortlog [-s] [-n] [-e] [--format=json] [<rev> | <range>] [[--] <path>...]`
  &mdash; group the commits that `kit log` would show by author, as
  `<author> (<count>):` followed by each subject, indented six spaces and
  oldest first, then a blank line. The groups sort by author, or with `-n`
  by count, largest first, then author. `-s` prints only
  `<count>\t<author>`, the count right-aligned in six columns. The author
  is the name that `kit log` prints, without a trailing `<email>`; `-e`
  keeps the email, and for a key adds the key id, as
  `<name> <ed25519:<hex>>`. Revisions and paths read as in `kit log`.
  `--format=json` prints one object per group,
  `{"author":...,"count":...,"subjects":[...]}`. With no revision and
  standard input that is not a terminal, kit reads `kit log` output from
  it, as git does.
- `kit archive [--format=tar|tar.gz] [--prefix=<dir>/] [-o <file>] <tree-ish>
  [<path>...]` &mdash; write the tree of `<tree-ish>` as a tar archive, for
  release builds. Only the tree is read, never the worktree. The format is
  `tar` unless `--format` names `tar.gz` (or `tgz`) or `-o` names a file
  ending in `.tar.gz` or `.tgz`; any other `--format`, or an `-o` file with
  another extension than `.tar`, is a usage error (exit `64`). Without
  `-o` the archive goes to standard output, which must not be a terminal.
  The output depends only on the tree: entries follow the order of the
  tree, each directory before what it holds; every entry has uid and gid
  0, user and group `root`, and the commit's time as its mtime (0 for a
  tree); files have mode 0644 or 0755, directories 0755, and symlinks are
  symlinks. When `<tree-ish>` names a commit, the archive starts with a pax
  global header whose `comment` is the full commit id, as git writes it.
  Paths longer than the ustar fields take a pax header. The archive ends
  with two zero blocks and fills whole records of 10,240 bytes. The gzip
  stream has mtime 0 and no file name. `--prefix` is put before every
  path; it must be relative and must not hold `..`. Each `<path>`, relative
  to the current directory, keeps only that file or directory and the
  directories above it; a path that matches nothing is a usage error. A
  chunked file is streamed one chunk at a time.
- `kit range-diff [--creation-factor=<n>] [--no-dual-color] <old-base>..<old-tip>
  <new-base>..<new-tip>` &mdash; show how each commit of a series changed
  between two versions of it, such as a branch before and after a rebase.
  `<old-tip>...<new-tip>` takes the merge base as both bases, and
  `<base> <old-tip> <new-tip>` takes one base for both. Each range lists
  its commits oldest first, without merges. kit pairs the commits by the
  assignment of least total cost, as git does. The cost of a pair is the
  number of lines of the diff, with three lines of context, between the
  diff parts of their patches; the messages do not count. Leaving a commit
  unpaired costs `<n>`% (default 60) of the number of lines of its own diff
  part. Each line reads
  `<n>:  <id> <s> <m>:  <id> <subject>`, with the old commit's subject
  when there is one, where `<s>` is `=` for the same
  patch, `!` for a changed one, `<` for an old commit with no partner and
  `>` for a new one; `-:  -------` stands for the missing side. A `!` line
  is followed by the diff of the two patches, indented four spaces. A
  patch is the author and the commit message followed by the diff part:
  the diff of the commit, with
  each file named on a `## <path> ##` line and no line numbers in the
  hunk headers. A side over 1,000 commits is an error that names the
  limit. kit never prints color, so `--no-dual-color` changes nothing.
- `kit describe [--tags] [--always] [--abbrev=<n>] [--long] [--dirty[=<mark>]]
  [--match <glob>]... [--exclude <glob>]... [<rev>]` &mdash; name `<rev>`
  (default `HEAD`) after the nearest tag that reaches it, as
  `<tag>-<n>-k<short id>`. `<n>` is the number of commits that `<rev>`
  reaches and the tag does not, as `rev-list <tag>..<rev>` counts them. The
  tag with the smallest `<n>` wins, and between equals the newest: the date
  of an annotated tag, or of the commit a lightweight tag names. Only
  annotated tags count, unless `--tags`. kit writes `k` where git writes
  `g`, so a kit name is never mistaken for a git one. A tag on `<rev>`
  itself prints alone, unless `--long`. `--abbrev=<n>` sets the length of
  the id (default 7), and `--abbrev=0` prints the tag alone. `--match` and
  `--exclude` keep or drop tags whose names match a glob, as `branch
  --list` reads it. With no tag, `--always` prints the short id, and
  otherwise kit prints `no names found` and exits 1. `--dirty` appends
  `-dirty`, or `<mark>`, when a tracked file differs from `HEAD` in the
  index or the worktree; it takes no `<rev>`.
- `kit grep [-i] [-w] [-v] [-n] [-l] [-c] [-q] [-F | -E | -G] [-e <pattern>]...
  [<pattern>] [--cached | <rev>...] [[--] <path>...]` &mdash; print the lines
  of tracked files that match a pattern, as `<path>:<line>`, with `-n` as
  `<path>:<number>:<line>`. By default kit searches the tracked files in the
  worktree, with their unstaged edits; untracked and ignored files are never
  searched. `--cached` searches the staged content, and each `<rev>` searches
  that revision's tree with `<rev>:` before each path, reading neither the
  worktree nor the index. A path limits the search to that file or the files
  below that directory. `-i` ignores case, `-w` keeps matches that are whole
  words, `-v` selects the lines that do not match, `-l` prints only the
  paths, `-c` prints `<path>:<count>` for each file with a selected line, and
  `-q` prints nothing. Patterns use the syntax of Rust's `regex` crate, which
  runs in linear time and has no backreferences; `-E` is the default, `-G` is
  read the same way, and `-F` takes the pattern literally. Several `-e`
  patterns select a line that matches any of them. A file with a NUL byte in
  its first 8 KiB prints `Binary file <path> matches`. Large files are read a
  chunk at a time. Exit status 0 means a line was selected, 1 none, and 64 a
  usage error, an invalid pattern, an argument that is neither a revision nor
  a path, or `--cached` with a revision.
- `kit apply [--index | --cached] [-R] [--check | --stat] <patch>...` &mdash;
  apply unified diffs, such as `kit diff`, `git diff` or `git format-patch`
  write, to the worktree. `--cached` applies to the index alone, and
  `--index` to both, which needs the worktree file to equal its index entry
  for every path the patch names. A hunk applies where its old lines match
  exactly, at the line its header names or the nearest line that matches;
  kit never applies with fuzz. Creations, deletions, renames and
  `old mode`/`new mode` lines apply. `-R` applies the patch in reverse,
  `--check` reports whether it applies and writes nothing, and `--stat`
  prints a diffstat and writes nothing. Either every file patch applies or
  nothing changes: a patch that does not apply exits 1 and names the file.
  A malformed patch, a binary patch, a copy, a symlink and a path that
  leaves the worktree exit 65 (SPEC-PATCH).
- `kit am <mbox>... | --continue | --skip | --abort` &mdash; apply each mail
  of a mailbox, as `git format-patch` writes it, as a commit on the current
  branch. The author is the mail's `From:` as an opaque identity, the
  message is its subject without the `[PATCH ...]` prefix followed by its
  body up to `---`, and the applier signs the commit. When a patch does not
  apply, kit changes nothing, keeps the mails in `.kit/am/` and
  exits 1. `--continue` commits the staged result with the stopped mail's
  message and author, and refuses when nothing is staged. `--skip` drops the
  stopped mail. `--abort` moves the branch, the index and the worktree back
  to where `am` started, and refuses when a tracked file holds a change that
  is not committed. While `am` is paused, merge, cherry-pick, revert, rebase
  and another `am` refuse to start. A mail with a `Content-Transfer-Encoding`
  other than `7bit` or `8bit`, or without a patch, exits 65 (SPEC-PATCH).
- `kit blame [--format=json | --porcelain | --line-porcelain] [-w] [-M] [-C]
  [--ignore-rev <rev>] [--ignore-revs-file <file>] [--ignore-rev-precise]
  [--first-parent] [--reverse] [-L <start>,<end>] [<rev>] <file>` &mdash;
  show line-level commit attribution. `--porcelain` emits git's grouped
  machine format &mdash; a per-line header (`<id> <orig> <final> [<group-len>]`)
  followed by a metadata block (author/committer, `author-time`/`-tz`,
  `summary`, a `boundary` marker on a file-history root, and `filename`) once
  per commit, with each content line tab-prefixed; `--line-porcelain` repeats
  the full block for every line. kit's documented divergences (consistent
  with `--format=json` and the `log` precedent): object ids are 64-hex;
  `author`/`committer` carry kit's Identity string, not `Name <email>`
  (`author-mail`/`committer-mail` are empty and both `*-tz` are `+0000`,
  since kit commits store a single UTC author plus timestamp); `filename` is
  the `-C` copy source on a cross-file copy; git's out-of-scope `previous`
  line is not emitted. In a shallow repository a line older than the
  boundary is credited to the boundary commit, which porcelain marks
  `boundary`, as git does (SPEC-SHALLOW §6). `-w` ignores whitespace when
  matching lines across revisions (like `git blame -w`, ignoring *all*
  whitespace), so a whitespace-only edit &mdash; reindent, tab↔space, spacing
  tweak &mdash; doesn't reattribute the line; output still shows the file's
  current bytes. `-M` detects lines moved *within* the file and `-C` lines
  copied *from other files* (like `git blame -M`/`-C`; `-C` implies `-M`,
  and repeating it widens the search: `-C` covers files changed in the
  commit, `-C -C` every file in the commit that creates the blamed file,
  and `-C -C -C` every file in any commit &mdash; a whole-tree search at each
  walk step, so a block copied from an unmodified source is still found).
  Detection is block-based: the
  longest contiguous moved/copied block above git's default thresholds (20
  alphanumeric characters for `-M`, 40 for `-C`) is credited to its origin,
  so a moved block next to genuinely-new lines is still split out, and
  combined with `-w` a block copied with a whitespace change is still
  detected. The inline numeric forms override the default threshold, like
  git: `-M<num>`/`-C<num>` (glued, no space) set the minimum alphanumeric
  character count, and a numeric `-C<num>` still counts toward the `-C`
  level (so `-C40 -C` is level 2 with threshold 40). The percent form
  `-M<num>%`/`-C<num>%` is accepted, but
  because kit's block detector has no similarity-ratio model the number is
  treated as the same char-count threshold &mdash; a deliberate, `log`-consistent
  divergence. Remaining divergence from git: a single unmatched run over
  10,000 lines is matched only as a whole, not by sub-block. Move/copy
  detection is merge-aware and
  implements git's per-parent mechanism (pinned against git 2.50.1): at a
  merge, every **real** parent is offered the unexplained lines in commit
  order, first-found-wins. A parent that contains the blamed file (and
  whose copy of it isn't byte-identical to an earlier parent's) supplies
  the within-file `-M` source, and its `-C` copy candidates are the files
  *modified between that parent and the merge*; a parent without that &mdash;
  because it deleted the file, holds a duplicate of an earlier parent's
  copy, or the file is newly added by the merge &mdash; has no `-M` source, and
  with `-C -C` its **entire tree** is searched instead. Everyday
  consequences (each pinned by a test with its git recipe): a block copied
  in from a side branch is credited to that side; an *unchanged* source
  file on the first parent is invisible (the block stays on the merge)
  while the same source *modified* in the merge does credit the first
  parent; a parent that deleted the blamed file can still supply the copy
  source; and for a file newly added by the merge every real parent is
  searched, first included. `-M` and `--ignore-rev` treat every relevant
  parent uniformly (first-parent-wins); under `--first-parent` all of the
  above runs against the first parent only.
  `--ignore-rev <rev>` (repeatable) and `--ignore-revs-file <file>` skip
  "noise" commits &mdash; mass reformats, license-header sweeps, renames &mdash; during
  attribution, like `git blame --ignore-rev`: a line that would be credited
  to an ignored commit falls through to the commit that previously changed
  it, while a line the ignored commit genuinely inserted stays put.
  `--ignore-rev` accepts any revision (short hash, ref, `HEAD~2`);
  `--ignore-revs-file` entries must be full hex object names, one per line,
  with blank lines and `#` comments (including inline) skipped &mdash; both
  matching git. A file over 16 MiB is a data error. (kit does not auto-read a `.git-blame-ignore-revs` file or
  a `blame.ignoreRevsFile` config key; pass the file explicitly.)
  `--ignore-rev-precise` (kit-only; requires `--ignore-rev` or
  `--ignore-revs-file` &mdash; a usage error otherwise) refines that fall-through
  with content matching instead of git's positional per-hunk guess: git
  pairs the k-th added line of a changed hunk with the k-th removed line
  purely by position, so a reformat/reorder can land a line on the wrong
  parent counterpart (or leave it credited to the noise commit as a
  "genuine insertion" when the hunk has no local counterpart at all); kit
  hashes line content, so it searches the **whole parent file** &mdash; not just
  the enclosing hunk &mdash; for the line's true surviving origin, and only
  overrides the positional guess when content evidence disagrees with it.
  Composes with `-w` (matching is over `-w`-normalized keys, same as
  `-M`/`-C`) and with merges (the search runs per relevant parent,
  first-parent-wins, same as the positional default). This is a
  **documented divergence** &mdash; the default `--ignore-rev` fall-through stays
  byte-identical to git; see "Divergences from Git" below.
  Blame rejects files above 100,000 lines, including file-history roots.
  After trimming the common prefix, the LCS comparison table is capped at
  64 MiB. Larger comparisons use the line diff's bounded Myers search. It
  stays minimal up to 4096 edits; beyond that, unaligned lines keep the newer
  commit as their origin. Reassembly, line buffers, and attribution memory
  grow linearly with file size; the table cap is not a total memory cap.
  The history walk is
  **merge-aware by default** (like `git blame`): at a merge, a line is
  credited to whichever parent's side actually wrote it, so a line merged in
  from a side branch is attributed to its authoring commit rather than the
  merge. `--first-parent` (like `git blame --first-parent`) follows only
  each commit's first parent, so such a line is instead credited to the
  merge commit &mdash; the older linear-history behavior; it composes with
  `-w`/`-M`/`-C`/`--ignore-rev`. `-L`
  restricts output to a line range &mdash;
  `<start>,<end>`, `<start>,+<n>` (n lines forward), `<start>,-<n>` (n
  lines back, ending at `<start>`), `<start>,` (to EOF), `,<end>` (from
  start of file), or a bare `<start>` (to EOF); bounds are 1-based and
  inclusive, an inverted range is swapped, and an over-long end is
  clamped to EOF, matching `git blame -L`. An optional
  `<rev>` (a ref, hash, or `HEAD~2`-style spec) blames the file as of
  that revision instead of `HEAD`. `--reverse <start>..<end>` walks
  history *forward* instead of backward (like `git blame --reverse`):
  it blames the `<start>` version of the file and attributes each line to
  the **last** commit in the range in which it still existed &mdash; useful for
  "which commit removed or last touched this line." `<start>..` defaults
  `<end>` to `HEAD`; an explicit `<start>` is required (kit reports a
  clear error for a missing range or open start, where `git` prints a
  cryptic "dig up from" message &mdash; a deliberate divergence, like the `-L`
  diagnostics). A line that never survives a step stays on `<start>`
  (git marks such lines with a leading `^`; kit's tab format carries no
  `^`, consistent with its existing boundary-marker omission). `-w` and
  `-L` compose with `--reverse`. If the first-parent walk from `<end>`
  cannot read a commit or finds another object type, the error names that
  object. If the walk exceeds 1,000,000 commits, the error names the limit.
  In either case, blame prints no attribution. Default emits
  `<short12>\t<line_num>\t<text>` per line; `--format=json` emits JSONL
  with keys `hash`, `line_num`, `author`, `timestamp`, `text`.
- `kit verify <rev> [--trusted] [--trust-roots <path>] [--full]` &mdash; verify the
  signature on a commit, remix, or signed tag. `<rev>` is an object
  hash, a branch/tag name, or `HEAD`; a tag name resolves to its
  annotated-tag object when one exists. By itself this only proves the
  object's own embedded `signer` produced the signature &mdash; it does NOT
  check `signer` against any allow-list, so a signature from an
  unrecognized key verifies identically to one from a key you actually
  trust. Pass `--trusted` (or `--trust-roots <path>`) to additionally
  cross-check `signer` against the trust-roots registry `kit trust`
  manages. An unlisted signer and a bad signature both exit with code 65.
  The diagnostic distinguishes them. Only the named object's signer
  must appear in the registry, even with `--full`. `--trust-roots` defaults to
  `$XDG_CONFIG_HOME/kit/trust-roots.toml`; an in-repo path is refused
  unless passed explicitly (see `kit trust` below and
  `docs/THREAT-MODEL.md` §5). A verified signature proves the embedded
  signer produced the commit; it does not bind that signer to a person
  or organization. `--full` also checks each commit in the revision's
  history. For a signed tag, kit walks history only when the tag points
  directly to a commit. In a shallow repository, ordinary verification
  checks the available history. It names the boundary only if the walk
  reaches it. A complete walk prints `ok: history verified`. While any
  boundary remains in the repository, `--full` exits `65` (`DATAERR`)
  even on a complete branch and suggests
  `kit fetch --unshallow` (SPEC-SHALLOW §3.3).
- `kit prove <revision> [<path>] [--chunk N | --range OFFSET:LEN]
  [-o FILE] [--format=json]` &mdash; build a disclosure
  bundle proving that `<path>` (repository-relative, split on `/`;
  omitted: the root tree), chunk `N` of a ChunkedBlob, or byte range
  `OFFSET:LEN` belongs to `<revision>` (a commit or remix). `--chunk`
  and `--range` are mutually exclusive. `LEN` must be greater than 0.
  A range into a chunked file reads only the chunk that holds `OFFSET`; its
  bundle carries the chunk's span, so the verifier reports the absolute
  file offset at any position. Writes the bundle to
  `-o FILE`, or to stdout when stdout is not a TTY (refuses to write
  binary to a TTY). Default status line: `proof: <bytes> B for <path>
  @ <short id> (<kind>)` (stderr when the bundle goes to stdout).
  `--format=json` emits `{commit_id, path, selector, bundle_bytes,
  bundle_blake3, output}`. Missing path/object exits `66` (`NOINPUT`);
  a range that crosses a chunk boundary or an invalid selector exits
  `65` (`DATAERR`).
- `kit verify-proof <commit-id> <bundle-file|-> [--expect-path PATH]
  [--trusted] [--trust-roots PATH] [--format=json] [--payload-out FILE]`
  &mdash; verify a disclosure bundle against a trusted 64-hex commit id.
  `<commit-id>` is not resolved as a revision. `-` reads the bundle from
  stdin. `--expect-path` compares the authenticated path to `PATH` and
  fails with `65` (`DATAERR`) on mismatch &mdash; the SPEC-DISCLOSURE rule
  that the caller compares the returned path. `--trusted` /
  `--trust-roots` reuse `kit verify`'s trust-roots flow against
  `Disclosed.signer`; `signature_valid == false` is always a failure: the
  command exits `65` (`DATAERR`), with or without trust roots, and writes
  no `--payload-out` file. A verified bundle proves the content
  belongs to the commit id; binding the signer to a person or org stays
  application policy (trust roots). Default output mirrors `kit
  verify`: `ok: <kind> <path> @ <short id>, <bytes> B, signer <keyid>
  (valid|INVALID signature)[, signer trusted]` or `bad: <reason>`. A failure
  prints `bad:` (never `ok:`), including `bad: ... (INVALID signature)`.
  The `bad:` line goes to stdout, or to stderr with `--format=json`, which
  still prints the full report, with `"signature_valid":false`, to stdout.
  `--format=json` prints the disclosure report plus
  `signer_trusted` (`true`/`false`/`null`), including `step_inner_roots`
  (hex array) and `chunk_inner_root` (hex or `null`). `--payload-out FILE`
  writes the verified payload bytes.
- `kit cat <hash>` &mdash; display an object by its hash.
- `kit hash <file>` &mdash; hash a file and store it as a blob.
- `kit tree` &mdash; snapshot the working directory as a tree object.

Read-only plumbing (object/ref inspection, for scripts and agents):

- `kit cat-file (-t | -s | -p) <object>` / `kit cat-file --batch` &mdash;
  inspect a stored object (like `git cat-file`). `-t` prints the type
  (`blob`/`tree`/`commit`/`tag`; kit's `remix` is the one non-git type);
  `-s` prints the size (the content byte length for blobs &mdash; matching git &mdash;
  but kit's serialized size for trees/commits, which differs); `-p`
  pretty-prints (a blob's raw bytes, a tree as `<mode> <type> <hash>\t<name>`
  lines, or a readable commit/tag summary). `--batch` reads object names
  from stdin (one per line) and emits, per object, a `<hash> <type> <size>`
  header line followed by the content and a trailing newline (`<name>
  missing` for unknown objects); `<size>` is the byte length of the content
  that follows, so blobs are byte-exact with git while commit/tree content
  (and its size) is kit-shaped, as with `-p`. `<object>` resolves through
  the shared revspec grammar (hash, ref, `HEAD`, `HEAD~n`/`^`), or as
  `<rev>:<path>`, the object at `<path>` in the tree of `<rev>`.
- `kit show [--stat] [<object>...]` &mdash; display objects (like `git show`),
  defaulting
  to `HEAD`. A **commit**/**remix** prints a header (`commit <hash>`,
  `Author:`, `Date:`, message indented four spaces &mdash; matching `kit log`)
  followed by the unified diff against its first parent; that diff body is
  produced by the same code as `kit diff`, so `show <commit>` is
  byte-identical to `diff <parent> <commit>` (modulo abbreviated `index`
  ids). Renames are detected as in `kit diff`, at the default 50%
  threshold; `kit log -p` and `kit log --stat` do the same. `--stat` shows a diffstat instead of the full patch for
  commit/remix objects (like `git show --stat`); non-commit objects are
  shown as usual. A **tag** prints its header then the peeled target object; a **tree**
  is listed as `<mode> <type> <hash>\t<name>` lines; a **blob** prints its raw
  contents. Multiple objects may be given. As with `log`, the commit/tag
  header carries kit's signed `Identity` and 64-hex BLAKE3 ids, so those
  header lines diverge from git's `Author: Name <email>` / 40-hex form (the
  same documented divergence as `log`); the diff body, tree listing, and blob
  output match git. `<object>` resolves through the revspec grammar, or as
  `<rev>:<path>`: the blob or tree at `<path>` in the tree of `<rev>`.
- `kit ls-tree [-r] [-z] <tree-ish> [<path>...]` &mdash; list a tree's entries
  as `<mode> <type> <hash>\t<name>` (git octal modes
  `100644`/`100755`/`120000`/`040000`; the hash is 64-hex BLAKE3). `-r`
  recurses, showing leaf blobs with full paths and omitting tree lines
  (like git); `-z` NUL-terminates records and emits raw paths (otherwise
  special-byte paths are C-style quoted). Trailing pathspecs limit the
  listing.
- `kit ls-files [-s] [-z] [--others] [--ignored] [--exclude-standard]` &mdash;
  list files in the index or untracked worktree files (like
  `git ls-files`). Default prints tracked paths, one per line, sorted. `-s`
  (`--stage`) prints stage info as `<mode> <hash> <stage>\t<path>` (git
  octal mode; `<stage>` is always `0` &mdash; kit has no merge stages). `--others`
  lists untracked worktree files instead; `--exclude-standard` drops
  ignored ones (per `.gitignore`/`.kitignore`) and `--ignored` inverts to
  show only ignored files (`--ignored` requires `--others`, like git's `-i`
  outside an
  `-o`/`-c` selection). `-z` NUL-terminates records and emits raw paths
  (otherwise special-byte paths &mdash; including under `-s` &mdash; are C-style quoted).
- `kit rev-parse [--short[=N]] [--abbrev-ref] [--show-toplevel] [--is-shallow-repository] [--verify [-q]] [<rev>...]`
  &mdash; resolve revisions to object ids. Bare `<rev>...` prints each resolved
  64-hex id; `--short[=N]` abbreviates (default 7, a BLAKE3 prefix);
  `--abbrev-ref HEAD` prints the current branch; kit always errors on an
  unresolvable revision; `<rev>:<path>` prints the id of the object at
  `<path>` in the tree of `<rev>`; `--show-toplevel` prints the
  repository root (the directory holding `.kit`, found by walking up from
  cwd). `--is-shallow-repository` prints `true` when `.kit/shallow` exists
  and `false` otherwise. `--verify <rev>` takes exactly one revision, prints its full id and
  needs the object in the store. On any other input it prints nothing on
  stdout and exits `1` (`64` when the count of revisions is not one).
  `-q`/`--quiet` also drops the message. `--verify` does not combine with
  `--abbrev-ref` or `--show-toplevel`.
- `kit rev-list [--count] [-n <n> | --max-count=<n>] <rev>` &mdash; list the
  commit ids reachable from `<rev>` in reverse-chronological (topological)
  order, one 64-hex id per line; `--count` prints the number instead.
  `<rev>` is a revision, a range `A..B` or a symmetric range `A...B`, read
  as `kit log` reads them, and the walk is the walk of `log`, so the order
  matches. `-n` and `--max-count` keep the first `<n>` commits of that
  order, and `--count` counts what is left. `<n>` is a non-negative
  integer; `0` lists nothing, and a value above the history lists all of
  it. Any other value, a negative one included, is an error (exit `65`,
  or `64` when it starts with `-`). It takes one revision or range. A walk
  that would
  read more than 1,000,000 commits, or that meets a commit that is missing,
  corrupt or not a commit, exits `65` with an error that names the limit
  or the commit.
- `kit merge-base [--is-ancestor] <a> <b>` &mdash; print the best common
  ancestor of two commits (64-hex; exit 1 with no output when there is
  none). `--is-ancestor` tests whether `<a>` is an ancestor of `<b>`,
  exiting 0 (yes) or 1 (no) with no output. Reuses the merge engine.
  Both forms read every commit they walk. A commit that is missing,
  corrupt or not a commit (a remix included) exits `65` with an error that
  names it and nothing on stdout, so a script can tell "cannot tell" (`65`)
  from "no" (`1`). A walk that would read more than 1,000,000 commits on
  either side also exits `65`, with an error that names the limit.
- `kit show-ref [--heads] [--tags] [<pattern>...]` &mdash; list refs as `<hash> <refname>`,
  sorted by ref name. Default shows `refs/heads/*`, `refs/tags/*`, and
  any `refs/remotes/*` tracking refs; `--heads`/`--tags` filter to one
  namespace. A `<pattern>` keeps a ref that it equals, or whose trailing
  path components it equals (`main` keeps `refs/heads/main`, not
  `refs/heads/domain`); several patterns give the union. The command exits
  `1` with no output when nothing matches.
- `kit for-each-ref [--format=<fmt>] [<pattern>...]` &mdash; iterate refs
  (heads, tags, and remote-tracking refs), sorted by ref name (like
  `git for-each-ref`). The default line
  is `<objectname> <objecttype>\t<refname>`. `--format` substitutes
  `%(atom)` tokens (`refname`, `refname:short`, `objectname`,
  `objectname:short`, `objecttype`; `%%` is a literal `%`); the object id is
  64-hex BLAKE3. Optional `<pattern>` arguments filter to refs whose full
  name equals or is under each pattern.
- `kit symbolic-ref [--short] <name> [<ref>]` &mdash; read or write a symbolic ref
  (currently only `HEAD`), like `git symbolic-ref`. Without `<ref>`, prints
  the full target (`refs/heads/main`), or just the branch name with `--short`;
  errors when HEAD is detached / not symbolic. With `<ref>` (which must be
  under `refs/heads/`), repoints HEAD at that branch &mdash; the plumbing form,
  which does **not** touch the worktree; the branch need not exist yet
  (matching git).
- `kit update-ref [-d] <ref> [<newvalue> [<oldvalue>]]` &mdash; create, update, or
  delete a ref under `refs/heads/` or `refs/tags/` (other namespaces are
  rejected), like `git update-ref`. `<newvalue>`/`<oldvalue>` resolve through
  the revspec grammar. With no `<oldvalue>` the write is unconditional; with
  one it is a compare-and-swap that fails unless the ref currently holds that
  value. In update mode an all-zero `<oldvalue>` requires the ref to be absent
  (git's create-only form). `-d` deletes the ref (optionally verifying a
  **concrete** `<oldvalue>` first &mdash; an all-zero value is rejected, since a ref
  asserted absent has nothing to delete); deleting a branch refuses the
  currently checked-out one &mdash; a kit safety divergence (git's plumbing would,
  leaving HEAD dangling).
- `kit ref list [--pattern <glob>]` &mdash; print every ref's full name and
  resolved hash, one `<refname> <hash>` line per ref, sorted lexicographically
  by name. Covers `refs/heads/*`, `refs/tags/*`, and `refs/remotes/*/*` &mdash; the
  same read scope as `show-ref`/`for-each-ref`. An empty repo (no commits yet)
  prints nothing and still exits 0. `--pattern` filters to full ref names
  matching a shell glob (`*` spans `/`, `?` matches one char, `[...]` is a
  character class &mdash; the same matcher as `branch --list`/`tag -l`). This is
  the stable inspection surface for refs: scripts should use it
  instead of `ls`/`cat` on `.kit/refs/`, which is not a supported interface.
- `kit ref cat <name>` &mdash; print the resolved hash for exactly one ref,
  following `HEAD`'s symbolic indirection (`HEAD` is kit's only symbolic
  ref). `<name>` must be a fully-qualified ref name &mdash; `refs/heads/<b>`,
  `refs/tags/<t>`, `refs/remotes/<r>/<b>` &mdash; or the literal `HEAD`; these are
  exactly the names `ref list` prints, so the two commands round-trip.
  Errors (exit 1) if the ref does not exist, or if HEAD is symbolic but its
  target branch has no commit yet.

Attestations:

- `kit attest [--commit <hash>] [--algorithm <alg>] [--signer <kind>]
  [--predicate-type <uri>] [--predicate-file <path>]
  [--external-signer-arg <V>]... [--additional-signer "<spec>"]...` &mdash;
  produce a signed DSSE attestation for a commit. The signed payload is
  an [in-toto v1 Statement](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
  carrying the commit hash as `subject` and the user-supplied
  predicate, wrapped in a DSSE envelope. On success prints the
  att-id (BLAKE3 over the canonical envelope, 64 hex) and stores the
  envelope under `.kit/attestations/<commit>/<att-id>.dsse`.

  Flags:

  - `--commit <hash>` &mdash; commit to attest. Defaults to HEAD.
  - `--algorithm <alg>` &mdash; `ed25519`, `secp256k1`, or `p256`.
    Defaults to `attest.default_algorithm` in config, else `ed25519`.
  - `--signer <kind>` &mdash; `repo-key` (default), `keystore`, or
    `external`. Picks the primary signer.
  - `--predicate-type <uri>` &mdash; predicate-type URI written into the
    Statement. Defaults to the empty-predicate placeholder URI.
  - `--predicate-file <path>` &mdash; JCS-canonical JSON object used as the
    predicate body. Omitted ⇒ `{}`.
  - `--external-signer-arg <V>` &mdash; repeatable argv token passed to the
    external-signer subprocess. If any instance is supplied the full
    list REPLACES `attest.external_signer_args` from config.
  - `--additional-signer "<spec>"` &mdash; repeatable; adds a second (or
    third, …) signature to the envelope. `<spec>` is a
    comma-separated `key=value` list: `algorithm=<alg>,signer=<kind>
    [,path=<file-or-binary>][,args=<a>|<b>|<c>]`. Here `signer=`
    accepts only `repo-key` or `external` (**not** `keystore`) &mdash; unlike
    the top-level `--signer`, which also takes `keystore`. Signers run in
    the
    order given; the resulting `{keyid, sig}` tuples appear in that
    same order in the envelope. Any signer failure aborts the
    attestation &mdash; no partial envelopes are written.

  Example &mdash; sign with two algorithms at once:

  ```sh
  kit attest --algorithm ed25519 \
              --additional-signer "algorithm=p256,signer=repo-key" \
              --predicate-type https://example.com/review/v1 \
              --predicate-file review.json
  ```

- `kit verify-attest [--commit <hash>] [--trust-roots <path>]
  [--algorithm <alg>] [--predicate-type <URI>] [--format=json]` &mdash; report every attestation attached to a
  commit. For each envelope, looks each signature's `keyid` up in the
  trust-roots registry and verifies the DSSE PAE. Reports per-
  signature verdicts to stderr; with `--format=json`, also emits one JSON
  object to stdout: `{"ok":<bool>,"commit":"<64-hex>","error":"<string>|null",
  "attestations":[{"id":"<64-hex>|null","error":"<string>|null",
  "signatures":[{"keyid":"...","algorithm":"<string>|null","verified":<bool>,
  "reason":"<string>|null"}]}]}` &mdash; the JSON `signatures` list is unfiltered
  (it always carries every signature, independent of `--algorithm`, which
  only filters the stderr report). Exits `0` iff at least one envelope binds
  to the commit, has a trusted signature, and matches `--predicate-type` when
  set. Untrusted envelopes remain in the report. Exits `65` (`dataerr`) if
  none passes,
  `1` (`general_error`) if the commit has no attestations. In a shallow
  repository an attestation about a commit beyond the boundary is reported
  as beyond it, never as verified: the report says so, the final line says
  the commit is not verified, and the JSON object carries
  `"beyond_shallow_boundary":true` (SPEC-SHALLOW §6).

  Flags:

  - `--commit <hash>` &mdash; commit to verify. Defaults to HEAD.
  - `--trust-roots <path>` &mdash; path to a trust-roots TOML file
    (`[[trust_root]]` entries with `keyid`, `kind`, `pubkey_hex`).
    Defaults to `$XDG_CONFIG_HOME/kit/trust-roots.toml`. kit refuses
    to verify against an in-repo path unless `--trust-roots` is
    passed explicitly &mdash; without that gate, a hostile clone could
    ship its own trust-roots and have verification print "ok"
    against attacker keys.
  - `--predicate-type <URI>` &mdash; require an exact predicate type from the
    signed statement. Use this in CI to require the intended claim.
  - `--algorithm <alg>` &mdash; filter reported signatures by algorithm
    (`ed25519`, `secp256k1`, `p256`). Unmatched signatures are
    omitted from the report.

  Example:

  ```sh
  kit verify-attest --trust-roots ~/.config/kit/trust-roots.toml
  ```

- `kit trust add <keyid> <pubkey-hex> [--kind <kind>] [--trust-roots <path>] [--force]` /
  `kit trust list [--trust-roots <path>] [--json]` /
  `kit trust remove <keyid> [--trust-roots <path>] --yes` &mdash; manage the
  trust-roots registry `kit verify --trusted` and `kit verify-attest`
  read (same `[[trust_root]]` TOML file, same default path). `add`
  validates `pubkey-hex` decodes and, if `keyid` embeds a hex/digest
  body (the `<algorithm>:<hex>` or `blake3:<hex>` shapes), that it
  matches the given pubkey &mdash; a mismatch is rejected, not silently
  dropped. `--kind` defaults to `ed25519` (commit/remix/tag signing is
  Ed25519-only today); `p256-sec1` and `secp256k1`
  only matter to `verify-attest`.
  `add` refuses to overwrite an existing keyid without `--force`;
  `remove` requires `--yes` and fails if the keyid isn't registered.
  `list --json` emits a JSON array of `{keyid, kind, pubkey_hex}`.

  Example:

  ```sh
  kit keygen --print-pubkey                     # ed25519:<hex>
  kit trust add ed25519:<hex> <hex>              # trust your own key
  kit trust list
  kit verify --trusted HEAD
  ```

Branches / refs:

- `kit branch` / `kit branch <name>` / `kit branch -d <name>` &mdash;
  list, create, or delete branches. The default list prints `<marker>
  <name>` with no commit id (like `git branch`); `* ` marks the current
  branch. `-v`/`--verbose` adds the abbreviated tip id and commit subject
  (`<marker> <name> <short> <subject>`, name column padded like
  `git branch -v`); the abbreviated id is a BLAKE3 prefix, not a 40-hex
  SHA-1 prefix. `--format=json` on the list form emits JSONL with keys
  `name`, `current`, `hash`.
- `kit branch -D <name>` &mdash; force-delete. kit does not track per-branch
  merge status, so `-D` behaves like `-d` here: both error on an absent
  branch (like `git branch -D <missing>`) and both refuse the checked-out
  branch (deleting it would dangle HEAD).
- `kit branch -m [<old>] <new>` &mdash; rename a branch (the current branch
  when `<old>` is omitted). CAS-guarded: refuses to clobber an existing
  `<new>`, and moves HEAD when the renamed branch is checked out.
- `kit branch -u <upstream> [<branch>]` (`--set-upstream-to`) &mdash;
  record the upstream of a branch in the repo config: the branch named, or
  the current one. `<upstream>` is a `<remote>/<branch>` whose remote-tracking
  ref must exist.
  `kit branch --unset-upstream [<branch>]` removes the upstream of the
  branch named, or of the current one. Neither contacts a remote.
- `kit branch --show-current` &mdash; print the checked-out branch name (empty
  output on a detached HEAD), like `git branch --show-current`.
- `kit branch [-r|-a] [--list] [--contains [<c>]] [--no-contains [<c>]] [--merged [<c>]] [--no-merged [<c>]] [<pattern>...]`
  &mdash; filter the listing (like `git branch`). `-r` lists the
  remote-tracking branches of every remote as `<remote>/<branch>`. `-a`
  lists the local branches, then the remote-tracking branches as
  `remotes/<remote>/<branch>`. Both read local refs and contact no remote,
  they list like `--list` does (positional patterns filter), and they cannot
  combine with `-d`, `-D` or `-m`. `<pattern>` arguments are
  shell globs matched against branch names (`*`, `?`, `[…]`; `*` spans
  `/`, so `feature/*` works &mdash; git's non-pathname `wildmatch`); a branch is
  kept if it matches any pattern. Patterns are only treated as filters in
  list mode &mdash; with `--list` or any ancestry filter present &mdash; so
  `kit branch <name>` still creates a branch. `--contains [<c>]` keeps only
  branches whose tip has `<c>` as an ancestor; `--no-contains [<c>]` inverts
  it. `--merged [<c>]` keeps only branches already merged into `<c>` (that is,
  whose tip is an ancestor of it); `--no-merged [<c>]` inverts it. All four
  ancestry commit args **default to `HEAD`** when omitted (like git).
  An ancestry walk that meets a commit that is missing, corrupt or not a
  commit exits `65` with an error that names it and lists no branch.
  Patterns and ancestry filters combine (a branch must satisfy all of
  them). `--list` is an explicit list selector &mdash; listing is already the
  default when no create/delete/rename flag is given, but `--list` also
  enables `<pattern>` filtering (for example, `kit branch --list "release/*"`, or
  `kit branch --list main` to test existence).
- `kit checkout [-f] <branch>` &mdash; switch HEAD and restore files. Refuses to
  run when staged changes, dirty tracked files, or untracked path
  collisions would be overwritten; `-f` skips that check. It overwrites those
  paths with the target's version and replaces anything untracked that stands
  in the way of a path of the target, a file or a whole directory. Other
  untracked files are kept. Non-colliding untracked files are
  preserved across the switch (git branch-switch semantics); tracked
  files the target tree drops are removed, with emptied directories
  pruned. Prints `Switched to branch '<n>'`, or `Already on '<n>'` for a
  no-op switch (which still runs the dirty-worktree guard).
- `kit checkout [-f] -- <path>...` &mdash; restore the paths from the index. It
  runs `kit restore [-f] <path>...`, so it refuses a file with unstaged edits
  unless `-f` is given.
- `kit checkout [-f] <rev> -- <path>...` &mdash; restore the paths from `<rev>`
  into the index and the working tree. It runs `kit restore [-f] --source
  <rev> --staged --worktree <path>...`, so it refuses a file with unstaged
  edits unless `-f` is given. Any other argument before the `--` is a usage
  error.
- `kit restore [-S|--staged] [-W|--worktree] [--source <rev>] [-f] <path>...`
  &mdash; discard worktree changes of the paths (restore them from the index),
  or with `--staged` unstage them (restore the index entry from `HEAD`). With
  both flags it restores the index and the worktree. `--source <rev>` takes the
  content from that revision's tree instead. A directory restores every tracked
  entry at or below it. The worktree restore refuses a file with unstaged
  edits unless `-f` is given.
- `kit checkout -b|-B <new> [<start>]` &mdash; create a branch at the
  start-point (default HEAD) and switch to it; `-b` refuses to clobber an
  existing branch, `-B` create-or-resets. Prints `Switched to a new branch
  '<new>'`.
- `kit switch <branch>` / `kit switch -c|-C <new> [<start>]` &mdash; git's
  modern branch-switch UX; a thin front-end over `checkout` with the same
  clobber guard and output. `-c` creates (refuses to clobber), `-C`
  create-or-resets, then switches. `switch -`, `switch @{-1}`, and
  `checkout -` return to the previous HEAD, detached when it was detached.
  `switch @{-N}` and `checkout @{-N}` return to the N-th previous HEAD, and
  `@{-N}` names its commit in any revision argument, such as
  `kit log @{-2}`. Each tree records its last 16 previous HEADs, so N runs
  from 1 to 16; N past the record is an error. A successful HEAD change
  atomically updates the local per-worktree `HEAD_HISTORY` and
  `PREVIOUS_HEAD` files (SPEC-WORKTREE). A missing or unreadable record
  reports `no previous branch`. Running an older kit's gc on a repository a
  newer kit uses can prune a previous HEAD; switching to it then reports
  `previous HEAD <id> was pruned; nothing to switch back to` and changes
  nothing.
- `kit clean [-n] [-f] [-d] [-x|-X] [<path>...]` &mdash; remove untracked files
  from the worktree. **Destructive, so it refuses to delete without an
  explicit `-f`** (matching git's `clean.requireForce` default); `-n`
  previews with `Would remove <path>` lines. Without `-d`, untracked
  directories are left alone (git semantics); `-d` recurses into them and
  removes them &mdash; but, like git, an untracked directory is only removed
  *wholesale* (shown `<dir>/`) when nothing inside survives: **ignored
  files are kept** (unless `-x`) and keep their parent directory, and a
  **nested repository** (a subdirectory containing `.kit`/`.git`) is left
  untouched (git needs the double-force `-ff` to remove one, which kit
  doesn't offer). `-x` also removes ignored files, `-X` removes *only*
  ignored (`-x` and `-X` are mutually exclusive). Trailing pathspecs limit
  the scope to matching top-level entries and whole directories (`.` means
  everything under cwd); a pathspec naming a file *inside* an otherwise
  fully-removable untracked directory is a known limitation &mdash; name the
  directory or use `.`. Ignore matching uses the shared path-aware ignore
  matcher (see "Ignore files" below).
- `kit tag [--format=json]` &mdash; list, create, or delete tags.
  - `kit tag` (no args) &mdash; list tags; annotated/signed tags are marked.
  - `kit tag -l [<pattern>]` &mdash; list tags, optionally filtered by a shell
    glob (for example, `kit tag -l 'v*'`), reusing `branch`'s `wildmatch` engine.
  - `kit tag <name> [<commit>]` &mdash; create a lightweight tag (a ref
    pointing straight at `<commit>`, default HEAD).
  - `kit tag -a <name> [-m <msg>] [<commit>]` &mdash; create an annotated tag
    object (target, tagger identity, message, timestamp). Without `-m`,
    `$EDITOR` is launched.
  - `kit tag -s <name> [-m <msg>] [<commit>]` &mdash; create a signed
    annotated tag: an Ed25519 signature over the canonical tag bytes
    under the distinct `kit.tag` domain. Verify with
    `kit verify <name>`.
  - `kit tag -d <name>` &mdash; delete a tag.
  - `--author <spec>` overrides the tagger identity (same grammar as
    `commit --author`).
  - `--format=json` &mdash; on the list form, JSONL with keys `name`, `hash`,
    `annotated`, `signed` (mirroring `branch --format=json`); on
    create/delete, one `{"ok":true,"kind":"…",...}` outcome object.
- `kit merge [--no-commit] [-m <msg>] [-s <strategy>] [-X <option>] [--format=json] <branch> | --continue | --abort` &mdash;
  three-way merge into
  HEAD. Fast-forwards and clean merges refuse to overwrite staged
  changes, dirty tracked files, or untracked path collisions. On
  conflict, the conflicting paths are materialized for resolution and a
  resumable state is recorded; see "Resolving conflicts" below.
  `-m`/`--message` overrides the merge commit message (default `Merge
  branch '<name>'`). `--no-commit` performs the merge and **stops before
  committing**: it stages the merged tree and records `MERGE_HEAD`, then
  leaves you to finish with `kit commit` (which records a two-parent
  merge commit) or `kit merge --continue`. A fast-forward creates no
  commit, so `--no-commit` does not affect it. The merge base walk reads
  every commit of both histories. One that is missing, corrupt or not a
  commit fails the merge with exit `65` and an error that names it, before
  it touches the files, the index or a ref.
  The merge follows renames. It pairs the files that each side removed and
  added with the similarity detection of `kit diff` (50% by default). When
  one side renames a file and the other side edits it, the edit goes to
  the new path. A rename on one side against a delete on the other is a
  rename/delete conflict at the new path. Two renames of one file to
  different names are a rename/rename conflict at both new paths. Both
  keep the renamed files in the working tree: `kit add` keeps a file and
  `kit rm` drops it. `cherry-pick`, `revert` and `rebase` follow renames
  the same way.
  `-X ours` and `-X theirs` (`--strategy-option=<option>`, also `-Xours`)
  resolve each conflict in a text file to that side's lines, and a conflict
  in a binary or large file to that side's whole file. Changes that do not
  conflict still merge from both sides, and the merge does not stop. An
  add/add conflict between two files takes that side's file. A
  modify/delete conflict, a file against a directory and two different
  modes still stop the merge. `-s ours` records a merge commit whose tree
  is the tree of `HEAD`: the other branch's changes are discarded. It
  never fast-forwards. `-s ort` and `-s recursive` name the default merge.
  Another strategy, another `-X` option and `-s ours` with `-X` are usage
  errors (exit 64).
  `--format=json` emits one JSON object to stdout for every outcome:
  `{"ok":true,"kind":"up-to-date"|"fast-forward"|"no-commit"|"merge-commit"|"aborted",...}`
  on success, or `{"ok":false,"kind":"conflict","conflicts":[<path>,...],
  "error":"..."}` on a conflict pause (and `{"ok":false,"error":"..."}` for
  any other error).
- `kit cherry-pick [-n|--no-commit] [-m|--mainline <parent-number>] [-X <option>] [--format=json] <hash> | --continue | --abort`
  &mdash; apply a commit to
  the current branch. Refuses to overwrite staged changes, dirty tracked
  files, or untracked path collisions. On conflict, records resumable
  state; see "Resolving conflicts" below. `-n`/`--no-commit` applies a
  **clean** pick to the index plus worktree without creating a commit (run
  `kit commit` when ready; the result has the current branch as its
  single parent). A `-n` pick that **conflicts** is refused before anything
  is written &mdash; kit cannot represent a staged-but-unresolved conflict, and a
  later `kit commit` only guards merges, so re-run without `-n` to use the
  resumable `--continue` flow. `-m`/`--mainline <parent-number>` selects which parent
  of a **merge** commit is the mainline (git semantics): it is required
  when replaying a merge (kit refuses to guess which side to diff
  against) and rejected for a non-merge commit. Note this differs from
  `git commit -m` &mdash; git's `cherry-pick -m` is mainline selection, not a
  message override. `-X ours` and `-X theirs` resolve conflicts as in
  `merge`; `ours` is the current branch and `theirs` the picked commit.
  `--format=json` emits one JSON object to stdout, same shape as `merge`
  (`"kind":"commit"|"no-commit"|"aborted"` on success, `"kind":"conflict"`
  with a `conflicts` array on a pause).
- `kit revert <commit> | --continue | --abort` `[-n|--no-commit] [-m|--mainline <parent-number>] [-X <option>] [--format=json]` &mdash;
  create a new commit that undoes `<commit>` (the inverse of cherry-pick:
  it applies the reverse of the target's diff). The commit message is
  `Revert "<subject>"` with a `This reverts commit <hash>.` trailer.
  This is a **forward** commit &mdash; it does not rewrite history, so the
  reverted commit stays reachable (no gc/recovery interaction). Same
  safety guards and resumable conflict workflow as cherry-pick.
  `-n`/`--no-commit` stages the reverted tree (index plus worktree) without
  committing, so you can revert several commits and commit once.
  **Reverting a merge commit needs `-m`** &mdash; the inverse depends on which
  parent is the mainline. `-m`/`--mainline <parent-number>` undoes the merge
  relative to that parent, counted from 1, as `cherry-pick -m` picks one. A
  merge without `-m`, a number out of range and `-m` on a commit that is not
  a merge are errors, and `-m` does not combine with `--continue` or
  `--abort`. `-X ours` and `-X theirs` resolve conflicts as in `merge`;
  `ours` is the current branch and `theirs` the text before the reverted
  commit. `--format=json` emits the same outcome-object shape as
  `merge`/`cherry-pick`.
- `kit rebase [-i|--interactive] [--autosquash|--no-autosquash] [--update-refs|--no-update-refs] [-X <option>] [-x|--exec <cmd>]... [--format=json] [--onto <newbase>] <revspec> [<branch>] | --continue | --abort | --skip`
  &mdash; replay commits onto a different base. The target is resolved through
  the shared revspec resolver (branch, tag, `HEAD~n`, full/short hash).
  `--onto <newbase> <upstream> [<branch>]` replays the commits of
  `<upstream>..<branch>` onto `<newbase>`. `<branch>` is a local branch and
  defaults to the current one. `<upstream>` is required with `--onto`, and
  `--onto` does not combine with `--continue`, `--skip` or `--abort`. Those
  three finish or undo an `--onto` rebase.
  Restore steps refuse to overwrite staged changes, dirty tracked files,
  or untracked path collisions. On conflict the rebase pauses with
  resumable state; `--skip` drops the current commit. See "Resolving
  conflicts" below. A commit to replay or an ancestor of the base that is
  missing, corrupt or not a commit fails the rebase before any change. So
  does a branch with more than 10,000 commits to replay, or a base with
  more than 1,000,000 ancestors, with an error that names the limit.
  In a shallow repository the commits to replay are found inside the
  window; when the base could be beyond the boundary, the rebase fails
  before any change with "the merge base is beyond the shallow boundary"
  and the hint to run `kit fetch --deepen` (SPEC-SHALLOW §6).
  `-X ours` and `-X theirs` resolve the conflicts of every replayed commit
  as in `merge`. As in git, `ours` is the base being rebased onto and
  `theirs` the commit being replayed. A paused rebase keeps the option for
  the commits that `--continue` and `--skip` replay.
  `-i`/`--interactive` opens the todo list in `$EDITOR` before any
  mutation. Each line is `<command> <commit> <subject>`, oldest-first
  (top is applied first). Reorder lines to reorder commits; delete a line
  (or use `drop`/`d`) to drop a commit; `reword`/`r` edits a commit's
  message when it is replayed; `squash`/`s` folds a commit into the
  previous one and combines their messages (via the editor); `fixup`/`f`
  folds in but keeps the previous message. A `squash`/`fixup` cannot be
  the first line (nothing to fold into) and is rejected before any
  mutation. Removing every line resets the branch to the base. A
  `reword`/`squash` whose replay hits a conflict still reopens the editor
  on `--continue`. `edit`/`e` replays the commit, then stops with clean
  files and index and exits 0. Amend the commit with `kit commit --amend`,
  add commits, or leave it, then run `kit rebase --continue`; staged or
  changed files that the next commit would overwrite stop the continue,
  so commit them first. After a conflict on an `edit` line, `--continue`
  commits the resolution and goes on without a second stop. `exec`/`x
  <command>` runs the rest of the line with `sh -c` in the worktree root,
  with its output on standard error.
  A command that exits non-zero, or that cannot start, stops the rebase
  after its line with exit 1; `--continue` goes on with the next line.
  `--skip` at an `edit` or `exec` stop is an error, since no commit is
  paused. `-x <cmd>`/`--exec <cmd>` adds an `exec <cmd>` line after each
  commit of the plan, or after the last commit of a squash or fixup
  chain; with several, the lines go in the order given, and with `-i`
  they show in the todo list. A command is one line and not empty.
  `--autosquash` moves each commit whose subject starts with `fixup! ` or
  `squash! ` (as `kit commit --fixup` and `--squash` write them) to just
  after the commit it names, and marks it `fixup` or `squash`. Repeated
  prefixes, as in `fixup! fixup! x`, name `x`. The target is an earlier
  commit of the range that is not itself moved: first one whose subject
  equals the rest of the subject, then, for a word of 4 or more hex
  digits, the one whose id starts with it, then the first one whose
  subject starts with it. Several commits for one target keep their
  order after it. A commit whose target is not in the range stays a
  `pick` where it is. With `-i` the todo list opens already arranged;
  without it the rebase runs the arranged plan without a todo list, as
  git 2.44 and later do. A `squash` still opens `$EDITOR` to combine the
  messages. `rebase.autosquash = true` in repo or user config turns
  `--autosquash` on for `-i`, and `--no-autosquash` turns it off.
  `--autosquash` does not combine with `--continue`, `--skip` or
  `--abort`.
  `--update-refs` keeps a stack of branches stacked: every other local
  branch that points at a commit being replayed moves to that commit's
  replacement, or to the folded commit when a squash or fixup folds into
  it. With `-i` the todo list holds an `update-ref refs/heads/<branch>`
  line (`u`) after that commit. Delete the line to leave the branch, move
  it, or type one for another local branch; the branch moves to the
  commit before the line. The rebased branch is never listed, and a
  branch checked out in another worktree is left out with a warning.
  Branches move only when the rebase finishes, just before the rebased
  branch, and each one moves only if it still points where it pointed
  when the rebase started. If one has moved, no branch moves: the rebase
  stops with exit 1 and stays in progress, so `--abort` restores
  everything, or put the branch back and run `--continue`. The same
  happens, with exit 75, when another command is changing the worktrees
  at that moment; `--continue` tries again. `--abort` moves no branch. The old tip of each moved branch goes to the recovery
  log, as the rebased branch's does. `rebase.updateRefs = true` in repo
  or user config turns it on, and `--no-update-refs` turns it off. The
  text output lists the moved branches on standard error, and
  `--format=json` adds `"updated_refs":[<branch>,...]` to the `rebased`
  outcome.
  `--format=json` emits one JSON object to stdout on the top-level
  outcomes: `{"ok":true,"kind":"up-to-date"|"rebased"|"aborted",...}` on
  success, `{"ok":true,"kind":"stopped","commit":"<hex>"}` at an `edit`
  stop, `{"ok":false,"kind":"exec-failed","command":"...","status":<n>|null,
  "error":"..."}` at a failed `exec`, and `{"ok":false,"kind":"conflict",
  "conflicts":[<path>,...],"error":"..."}` on a conflict pause. Best-effort on the interactive
  (`-i`) editing path and a handful of deep internal errors (for example, signer
  setup), which stay stderr-only.
- `kit rerere [status | diff | forget <path> | clear | gc]` &mdash; reuse
  recorded conflict resolutions. With `rerere.enabled = true` in repo or
  user config, `merge`, `cherry-pick`, `revert` and `rebase` record how
  each text conflict was resolved when the operation continues or its
  merge is committed (`Recorded resolution for '<path>'.`), and write the
  recorded resolution into the file the next time the same conflict
  appears (`Resolved '<path>' using previous resolution.`). A conflict
  and the same conflict with its sides swapped match. The resolution is
  left unstaged, so the operation continues only after `kit add`, unless
  `rerere.autoUpdate = true` stages it. Binary, delete/modify,
  file/directory, symlink and executable conflicts are not recorded.
  `status` lists the paths of the current conflicts that have an entry,
  and `diff` shows, for each, the change from the conflict with markers
  to the file now. `forget <path>` drops the recorded resolution of the
  current conflict at `<path>`. `clear` deletes every entry. `gc` deletes
  entries resolved `gc.rerereResolved` or more days ago (default 60) and
  unresolved entries `gc.rerereUnresolved` or more days old (default
  15). With no subcommand, `rerere` does nothing: kit records and replays
  as part of each operation. The cache lives in `.kit/rr-cache/`, shared by
  linked worktrees; [SPEC-RERERE](specs/SPEC-RERERE.md) gives its format.
  An entry that does not match the format is ignored with a warning and
  never applied.
- `kit bisect start | good | bad | skip | reset | run <cmd> [args…]` &mdash;
  binary search for a bug. `run` drives the loop automatically: it checks
  out each candidate, runs `<cmd>`, and classifies from the exit status
  (git's contract: `0`=good, `125`=skip, `1`–`127` else=bad, `≥128`=abort),
  then restores the original HEAD and prints the first bad commit. The
  candidate hash is also exported as `KIT_BISECT_COMMIT`. (kit's bisect is
  otherwise print-candidate &mdash; `start`/`good`/`bad`/`skip` print the next
  candidate rather than checking it out &mdash; so `run` checks out transiently
  for the test and parks nothing at the end.) Each candidate is checked out
  with `--force`, so a test command that scribbles on tracked files (a
  `Cargo.lock` refresh, a regenerated snapshot) doesn't block the next
  checkout. If every remaining candidate is skipped (exit `125`), `run`
  reports the result is ambiguous &mdash; like git's "the first bad commit could
  be any of …" &mdash; and exits non-zero rather than guessing. Caveat: in a
  sparse-checkout repo `run` materializes the **full** tree for each
  candidate (the transient checkout doesn't re-apply a persisted sparse
  cone). In a shallow repository the search runs inside the window; a range
  whose bad side reaches beyond the boundary fails with "the merge base is
  beyond the shallow boundary" and the hint to run `kit fetch --deepen`
  (SPEC-SHALLOW §6).
  Bisect reads every commit of the range and every ancestor of each good
  commit. One that is missing, corrupt or not a commit fails the step with
  an error that names it, and bisect offers no candidate. A range with more
  than 1,000,000 candidates, or a good commit with more than 1,000,000
  ancestors, fails the step with an error that names the limit. A bisect
  keeps at most 10,000 skipped commits; one more fails the skip.
- `kit gc [-n|--dry-run] [--grace-secs <secs>]` &mdash; reclaim unreachable
  objects (mark-and-sweep). Under the repo lock it expires stale recovery
  entries, computes the live set reachable from the retention roots (refs,
  stash, in-progress operations, attestations, and the recovery log of
  commits superseded by `commit --amend`/`reset`/`rebase`), then deletes
  unreachable objects at least as old as the grace window (default 14 days). It also
  retires local packs that are wholly dead past grace, rewrites packs that
  hold a quarter or more garbage, merges small packs and retires duplicate
  packs, copying what must survive into new packs before it retires the
  old ones. A damaged pack or a failed copy is kept and reported as a
  warning on standard error, and so is a retirement that stopped because a
  fetch, push or add held the store lock; the exit code does not change.
  `-n`/`--dry-run` reports what would be pruned without deleting, and
  reports packed garbage.
  **Run zero-grace collection only when the repository is idle.**
  Some writers store objects before publishing a ref. Collection can
  remove an unreferenced object as soon as its age reaches the grace
  window. A writer may reuse bytes with an old modification time.
  Keep collection separate from long or stalled imports and from writes
  when filesystem clocks disagree. See the
  [concurrency rules](specs/SPEC-GC.md#concurrent-writers-and-the-grace-window).
  **Fail-closed:** a missing/corrupt root, a
  malformed ref, or the reachability cap aborts the run with nothing
  deleted, and an object whose age can't be read is kept. See
  [`docs/specs/SPEC-GC.md`](specs/SPEC-GC.md).

### Resolving conflicts

`merge`, `cherry-pick`, and `rebase` all share one resumable-conflict
workflow. A path where both sides changed the **same regular file on
disjoint lines** is auto-merged line-by-line (the union of both edits, no
markers) &mdash; changes on different lines merge cleanly even when adjacent. A
conflict is only raised when the two sides' changed regions **overlap**
(modify the same or interleaving lines), for binary files, for a file above
the 1 MiB chunk threshold, or when the line diff of a side stops at its limit
of 4096 edits. When a 3-way merge cannot auto-resolve a path, the command:

1. Applies the merge's **clean (non-conflicting) changes** to the index
   and worktree (so, for example, files the operation adds/removes/modifies away
   from the conflict are already staged), then materializes the
   conflicting paths into the worktree (staging the ours-side blob so
   each path is "resolvable"):
   - **text** modify/modify (with *overlapping* line changes &mdash; disjoint
     ones auto-merge) and add/add → classic 2-way Git markers
     (`<<<<<<< ours` / `=======` / `>>>>>>> theirs`) are written into
     the file.
   - **binary**, **symlink / executable-mode**, **delete/modify**, and
     **file-vs-directory** → no markers (they would corrupt the file);
     the surviving side's content is left in place. Resolve these by
     hand. Each prints a per-path note.
2. Records resumable operation state under `.kit/` (see below) and exits
   non-zero.

To finish, for each conflicting path: edit the worktree file to its
resolved content (remove all conflict markers), `kit add <path>`, then:

```sh
kit merge --continue        # or cherry-pick --continue / rebase --continue
```

`--continue` refuses while any text-marker file still contains markers,
**and** refuses whenever a conflicted path's worktree resolution does not
match what is staged in the index &mdash; so an unstaged resolution can't be
silently dropped. This covers every shape: an edited regular **or
executable** file, a path deleted without `kit rm`, and a file replaced
by a symlink or directory without `kit add`. An *unchanged* conflict
(the worktree still equals the auto-staged ours-side, including its
executable / symlink mode) needs no re-`add` and continues. The committed
tree is built from the **resolved index/worktree** &mdash; not the
conflict-time "ours wins" snapshot &mdash; so your edits (including a third
distinct resolution) and the merge's clean changes both land. The check
that a resolution is staged hashes a large file one chunk at a time, and the
scan for markers skips a file above 1 GiB and reads a smaller one whole.

Alternatively:

```sh
kit merge --abort           # restore HEAD, branch ref, index, and worktree
kit rebase --skip           # rebase only: drop the current commit, keep going
```

`--abort` restores the pre-operation state (or fails with a clear,
recoverable error and changes nothing). Starting a new merge / cherry-pick
/ rebase while one is already in progress is refused.

#### Operation-state files

All live under `.kit/`; rebase keeps its state inside
`.kit/rebase-apply/`. These use Git-compatible names plus one documented
kit sidecar. The `.kit/index` stays a single-stage **resolved** staging
area &mdash; there are no unmerged index stages (SPEC-INDEX is unchanged).

| File                          | Meaning                                              |
| ----------------------------- | ---------------------------------------------------- |
| `MERGE_HEAD`                  | other parent of an in-progress merge (presence ⇒ merge) |
| `CHERRY_PICK_HEAD`            | commit being applied by an in-progress cherry-pick   |
| `ORIG_HEAD`                   | HEAD before the operation, used by `--abort`         |
| `MERGE_MSG` / `CHERRY_PICK_MSG` | pending commit message                             |
| `kit-conflicts`              | kit sidecar: one line per conflicting path with the conflict kind and base/ours/theirs blob hashes |
| `rr-cache/`                   | recorded conflict resolutions, shared by linked worktrees: a `version` file and one directory per conflict id holding `side1`, `side2` and, once recorded, `postimage` (see SPEC-RERERE) |
| `am/`                         | paused `kit am` state (`orig-head`, `next`, `last`, and the mails `0001`...) |
| `rebase-apply/`               | rebase state (`head-name`, `orig-head`, `onto`, `todo`, `actions`, `done`) plus a `kit-conflicts` sidecar when paused. `actions` lists the steps that remain, one per line: `pick`, `reword`, `squash`, `fixup` and `edit` take the next commit of `todo` in turn, and `exec <command>` takes none. A plan with no `edit` or `exec` step writes only the keywords, one per commit of `todo`; any other plan starts the file with the line `kit-rebase-actions 2`, which a reader without `edit` and `exec` refuses as malformed state. `strategy-option` holds `ours` or `theirs` when the rebase runs with `-X`. An `update-ref <branch>` step in `actions` also takes no commit and needs the version line. `update-refs` holds one line per branch that `--update-refs` moves, `<old> <new> <branch>`, with `-` as `<new>` until its step runs |

### Remote configuration

- `kit remote [-v|--verbose] [--format=json]` &mdash; list the configured
  remotes. Bare `remote` prints **one remote name per line** (git-shaped);
  `-v`/`--verbose` adds the URL and direction
  (`<name>\t<url> (fetch)` / `(push)`). `--format=json` emits the remote
  configuration as JSON; an unset remote produces empty stdout.
- `kit remote add [<name>] <url>` &mdash; add a remote. With a `<name>`,
  registers a named remote (`remote.<name>.url`); without one, sets the
  flat default `remote_endpoint`. The URL MUST start with
  `kit+<scheme>://` (see below).
- `kit remote set [<name>] <url>` &mdash; alias for `kit remote add`.
- `kit remote remove <name>` (alias `rm`) &mdash; delete a named remote. The
  reserved name `default` clears the flat `remote_endpoint`.
- `kit remote rename <old> <new>` (alias `mv`) &mdash; rename a named remote
  and repoint any `branch.<b>.remote` upstream tracking it. Refuses to
  clobber an existing `<new>`. Removing or renaming a remote never
  touches the user-scoped `trusted_remote_endpoint`, which is keyed by
  exact URL rather than remote name (so the credential-trust gate is
  preserved).
- `kit remote get-url <name>` &mdash; print a remote's URL (use `default` for
  the flat default remote). `kit remote set-url <name> <url>` &mdash; change an
  existing remote's URL (validated like `remote add`).
- `kit remote compact [<name>] [<branch>...]` &mdash; merge the packs of each
  named branch's pack chain on the remote `<name>` (`default` when omitted)
  into as few packs as the remote's limits allow, and replace the chain with
  one node that lists them (SPEC-TRANSPORT §7.4). With no branch, every
  branch the remote holds. The merged packs hold exactly the objects of the
  packs they replace, and the branch heads keep their values, so the step
  changes no history. A clone then downloads a few packs instead of one per
  push. A clone that is behind downloads the merged packs once. The command
  downloads every pack of the chain, so it needs read and write access, and
  on a server with write grants it needs the `f` permission. A push that
  lands during the merge makes the merge read the chain again, up to eight
  times. A chain of one node and one pack is left alone. Nothing runs this
  step on its own: a remote where nobody runs it stays correct, and its
  clones download one pack per push.

### Shallow history

`kit clone` fetches full history by default. To limit the download, use
`kit clone --depth N`. Depth counts generations from each branch tip,
including the tip. A merge can bring in several commits at one generation.

| Remote | Shallow clone and fetch |
|---|---|
| SSH (`kit+ssh`) | Requires a server that advertises `HelloResponse.download_window`. |
| Connect (`kit+https` or loopback `kit+http`) | Requires a server that advertises `supports_download_window`. |
| File, S3 or closure export | Unsupported. |

If the remote cannot serve a depth, kit refuses the request. A depth that
covers the entire history leaves no shallow boundary. Use
`kit rev-parse --is-shallow-repository` to check.

By default, kit checks the signatures of the commits it receives. It makes
no claim about signatures beyond the boundary. `kit verify HEAD` reports
the boundary if the walk reaches it. `kit verify --full HEAD` fails while
the repository is shallow.
See [SPEC-SHALLOW](specs/SPEC-SHALLOW.md) for the verification rules.

### Remote transfers

Full clones, fetches and pulls also fetch portable attestations by default. They read
`refs/kit/attestmap` before listing code, then save valid envelopes whose
subjects exist locally. Signature trust remains a `verify-attest` decision.
Use `--no-attestations` or `fetch.attestations = false` to skip this work.
Use `--refetch-attestations` to retry every pack, including envelopes dropped
because their subjects were absent. Refetch overrides the config opt-out;
it conflicts with `--no-attestations`. Attestation failures print `warning:`
and leave the code fetch successful. Connect remotes without advertised
attestation support warn once per command and skip the log.

- `kit clone [--depth N] [--sparse ...] [-b <branch>] [-o <name>]
  [--tags | --no-tags] [--no-attestations | --refetch-attestations]
  [--no-verify-signatures] [-q|--quiet] <url> [<dir>]`
  &mdash; clone a repository into `<dir>` (defaults to the final URL path
  segment). A full clone takes the remote's tags as `kit fetch` does. A refused
  tag prints its line and the clone exits 1 after the checkout. `--sparse
  <pattern>...` persists the patterns and materializes only the
  matching files via the verifiable sparse-checkout pipeline (requires
  a build with `--features sparse-checkout`). Note this is an
  **enhancement over git**: kit's `--sparse` takes one or more PATTERN
  arguments, whereas git's `clone --sparse` is a boolean flag (it cones
  to the top-level files and you add patterns afterward). `--depth N` requests
  [shallow history](#shallow-history) and skips tags and attestations.
  kit records any boundary in `.kit/shallow`. `N` is from 1 to 2147483647,
  and `--depth` does not combine with `--sparse`.
  The clone keeps cutting large files like its source: it records the
  chunker of the first chunked file at the cloned HEAD (see `kit config
  chunker`).
  - `-b`/`--branch <name>` &mdash; check out `<name>` instead of the remote's
    default branch. The branch MUST exist among the remote's advertised
    refs; unlike the default heuristic (current default branch, falling
    back to whatever the remote advertises first) an explicit `-b` never
    silently substitutes another branch &mdash; a missing branch fails the
    clone with a "remote branch not found" error.
  - `-o`/`--origin <name>` &mdash; name the cloned remote `<name>` in the new
    repo's `.kit/config` instead of the implicit flat `default` remote
    (mirrors `kit remote add <name> <url>` at clone time). The name
    must be dot-free and ref-safe, like a named `remote add`. Tracking
    refs land under `refs/remotes/<name>/*` to match.
  - **From a closure export.** `<url>` may be `kit+closure://<dir>` or a
    plain path to a `MANIFEST.mkcl` written by `kit closure export
    --history --branch <name>`. The clone checks the manifest, every pack
    against its key, the closure of the root and every signature, as any
    clone does, and lands on the recorded branch. A plain path is saved
    as the `kit+closure://` URL of its directory.
- `kit fetch [<remote>] [--all] [-p|--prune] [--tags | --no-tags]
  [--no-attestations | --refetch-attestations]
  [--depth N | --deepen N | --unshallow]
  [--no-verify-signatures] [--format=json] [-q|--quiet]` &mdash; download from
  remote without merging. `--depth N` fetches up to `N` generations of each
  remote branch, `--deepen N` fetches `N` more generations below each commit of
  the boundary, as git does, and `--unshallow` fetches the full history and removes
  `.kit/shallow` (SPEC-SHALLOW §8.4). In a shallow repository, a fetch or pull
  without them keeps the depth of each branch. These requests, including
  `--unshallow`, skip tags and attestations and require a remote that serves
  [shallow history](#shallow-history). `--unshallow` fails in a full repository.
  A plain fetch in a full repository takes every remote tag by default
  (SPEC-TRANSPORT §1.4); `--tags` says so explicitly, and `--no-tags` skips
  them. The last of the two flags wins. A tag publishes to `refs/tags/<t>` only
  once its closure is local, its tag object carries its name and, with
  signature checks on, its history verifies. Each new tag prints
  ` * [new tag]         <t> -> <t>`. A refused tag prints
  ` ! [rejected]        <t> -> <t> (<reason>)`: a local tag with another value
  (`would clobber existing tag`, never moved), a name that is a directory of a
  local tag's name or the reverse (`conflicts with existing tag`), a signature
  failure, a name mismatch, a missing tag map or object, or a history past the
  check's bound.
  A remote tag name that kit cannot push prints a `warning:` line and is not a
  refusal. A tag listing that fails prints `error: tag listing failed: <error>`. A refused tag or a failed listing never stops the branches
  or the other tags, and the fetch then exits 1 after everything else is
  published; the next fetch tries the tag again.
  `--prune` then deletes the `refs/remotes/<remote>/<branch>` refs whose
  branch the remote lost, and prints ` - [deleted]         (none) ->
  <remote>/<branch>` for each. It runs only after every remote branch was
  fetched and verified, and it re-reads each candidate from the remote
  before it deletes it. It never deletes a local branch or a tag. With
  `--format=json` the object also has `"pruned":["<branch>"]`. Fetched branch tips
  are stored
  under `refs/remotes/<remote>/<branch>` (`refs/remotes/default/<branch>`
  for the flat default remote) and do not move local branches. `--all`
  fetches every configured remote (the flat default plus every named
  `remote.<name>.url`) in one invocation, printing each remote's usual
  `From <url>` plus per-ref summary in turn; mutually exclusive with an
  explicit `<remote>` argument. A per-remote failure does not stop the
  others &mdash; `fetch --all` continues through the full list and exits
  non-zero if any remote failed. `--format=json` emits one JSON object
  per remote fetched to stdout: `{"ok":true,"remote":"...","endpoint":"...",
  "updated":[{"name":"...","old":"<hex>|null","new":"<hex>"}],"tags":["..."],
  "tags_rejected":[{"name":"...","reason":"..."}],"tag_warnings":[...],
  "tag_listing_failed":"..."|null}` on success, with `"ok":false` when a tag
  was refused or the listing failed, or `{"ok":false,"error":"..."}` on
  failure.

  `<remote>` may also be `kit+closure://<dir>` or a path to a
  `MANIFEST.mkcl`. Such a fetch has no configured remote, so its tracking
  ref is `refs/remotes/closure/<branch>`. To pick the name, add the export
  as a remote first: `kit remote add usb kit+closure:///media/usb/x.closure`,
  then `kit fetch usb`. An export is read-only: a push to it fails. A
  manifest with no branch (written without `--branch`, or by kit 0.11) is
  refused with exit 65, because nothing names the tracking ref; re-export
  it with `--branch`. An incremental export (`--since`) fetches only into a
  repository that already holds its bases; elsewhere the fetch fails on the
  missing objects and publishes nothing.
- `kit pull [<remote>] [--all] [--rebase | --no-ff] [-X <option>] [--tags | --no-tags]
  [--no-attestations | --refetch-attestations]
  [--no-verify-signatures] [--format=json] [-q|--quiet]` &mdash; fetch, then
  fast-forward the current branch from `refs/remotes/<remote>/<branch>`. The
  fetch takes tags and reports them as `kit fetch` does; a refused tag makes
  the pull exit 1 after the branch moved. With `--rebase` or `--no-ff` the
  JSON object is the one of `kit rebase` or `kit merge` and carries no tag
  fields; the tag lines are on stderr and the exit status is 1. The fast-forward writes only
  the files the new tip changed; the others keep their inode and mtime.
  Divergent histories are
  refused; use `--rebase`, `--no-ff` or an explicit merge after resolving the
  divergence. `--rebase` fetches with the same signature checks, then replays
  the commits of the current branch that the fetched branch lacks onto the
  fetched branch, as `kit rebase` does. It prints nothing but `Current branch
  <branch> is up to date.` when the branch holds the fetched tip. A conflict
  pauses the rebase with the state and the instructions of `kit rebase`;
  finish it with `kit rebase --continue`, `--skip` or `--abort`. `--rebase`
  needs a branch `HEAD` with a commit and does not combine with `--all`.
  With `--format=json` it prints the object of `kit rebase`. `--no-ff` fetches,
  then merges the fetched branch into the current branch and always writes a
  merge commit, even when a fast-forward is possible. A conflict pauses the
  merge with the state of `kit merge`; finish it with `kit merge --continue`
  or `--abort`. `--no-ff` does not combine with `--all` or `--rebase`.
  `-X ours` and `-X theirs` resolve the conflicts of the `--no-ff` merge or
  the `--rebase` replay as in `merge` and `rebase`; a fast-forward has none. The
  fast-forward check reads every commit it walks; a commit that is missing,
  corrupt or not a commit fails the pull with an error that names it. Fresh repos
  with no local branch tip initialize the current branch/worktree from
  the remote default branch. `--all` pulls from every configured remote
  in turn (same enumeration and failure-tolerance as `fetch --all`),
  fast-forwarding the current branch from each; mutually exclusive with
  an explicit `<remote>` argument. `--format=json` emits one JSON object
  per remote pulled: `{"ok":true,"remote":"...","endpoint":"...",
  "branch":"...","old":"<hex>|null","new":"<hex>|null",
  "up_to_date":<bool>}` plus the tag fields of `kit fetch` on success, or
  `{"ok":false,"error":"..."}` on failure.
- **Automatic local pack maintenance (default on).** After applying a
  pack or pruning a remote-tracking ref, fetch and pull remove abandoned
  staging files and lone indexes past the 14-day grace period.
  They periodically retire wholly dead packs past grace, remove a pack
  that lost its index past grace only after a collection's mark found
  nothing live that needs it, and rewrite,
  merge and retire covered packs. `kit commit` runs the same step after
  it publishes, so a repository that never fetches does not build up
  packs, and `kit add` alone does not run it. A fetch or clone that applies packs creates the advisory stamp. A clone that finds fewer than
  32 pairs leaves it empty, and an empty stamp counts as never run, so the
  first fetch or commit that finds 32 pairs runs a full step. Set `gc.auto = false` in repo or user config to disable the
  step. A step has a 5 second budget before retirement, so a command that
  runs a due step can take about 5 seconds longer, and more when it retires
  packs. A maintenance failure leaves the command's exit status unchanged.
  Use `-q` to hide the maintenance lines. Fetch and fast-forward pull add a
  `maintenance` object to `--format=json` when collection was attempted or
  a file was removed. It contains `leftovers_removed`, `packs_retired`,
  `packs_rewritten`, `packs_merged`, `packs_retired_covered`,
  `bytes_copied`, `bytes_reclaimed`, `collection` and `elapsed` in
  milliseconds. `collection` is one of `not_due`, `complete`, `busy`,
  `roots_changed`, `over_budget`, `progress` (planned work is left; the
  next step is due in an hour) and `failed`. `kit commit` prints its
  maintenance line on standard error and adds nothing to its JSON.
- **Post-fetch signature verification (default ON).**
  `clone`/`pull`/`fetch` verify every commit/remix/tag the fetch newly
  introduces &mdash; the same check `kit verify <rev>` runs manually
  (`kit_core::sign::{verify_commit,verify_remix,verify_tag}`) &mdash; before
  publishing the remote-tracking ref. A structurally invalid or missing
  signature aborts with exit 65 (`DATAERR`) and leaves local branches, the
  working tree and the tracking ref of the failing branch untouched. The
  history of each tip a fetch publishes is checked, down to a tip an earlier
  signed fetch verified, so a fetch of a few new commits checks about those
  commits. The first signed fetch after an upgrade walks the whole history
  once. After a fetch with the opt-out, the next signed fetch walks back to the
  last tip a signed fetch verified. Opt out per invocation with
  `--no-verify-signatures`, or persistently for scripted/CI use via the
  **user-scoped** `pull.require_signed = false` config key &mdash; it cannot be
  set from a cloned repo's own `.kit/config` (see THREAT-MODEL.md §4).
  A tracking ref that a fetch with the opt-out published stays unverified
  until a signed fetch of that remote publishes the branch again. If that check
  fails, the fetch stops and the ref keeps the unverified tip. A ref for a
  branch the remote no longer lists is not checked again; `kit fetch --prune`
  removes it. Commands that read a tracking ref directly, such as
  `kit merge default/main`, `kit pull --rebase` and `kit pull --no-ff`, use
  whatever the last fetch published.
  `--all` applies the same verification (and the same opt-out) to every
  remote it iterates.
- **Library.** `clone`, `fetch` and `pull` run on the `kit-sync` crate
  (`rust/crates/kit-sync/README.md`), which an embedder can call directly.
- `kit push [<remote> [<src>:<dst>|<branch>|<tag>]] [--all | --tags]
  [--force|--force-with-lease] [--attestations] [--dry-run] [--format=json] [-q|--quiet]`,
  `kit push --delete <remote> <branch>|<tag>`
  &mdash; push refs and packs to a remote. With no `<remote>`, pushes the
  **current branch to its upstream** (the `branch.<b>.remote`/`.merge`
  tracking pair), falling back to the configured default remote; an
  explicit `<remote>` name overrides that choice. `<src>:<dst>` pushes the
  local branch `<src>` to the remote branch `<dst>`, and `<src>` need not be
  the current branch. A lone `<branch>` means `<branch>:<branch>`, as in
  `git push <remote> <branch>`. Each side is a branch name or a `refs/heads/<name>`
  ref. A refspec push goes through the same path as a plain push, so the
  lease and the non-fast-forward check apply, and it records an upstream only
  with `-u`. kit rejects a wildcard, a leading `+` (use `--force`), an empty
  `<src>` (use `--delete`), a ref outside `refs/heads/` and a refspec with
  `--all`. The default push is
  CAS-protected: a non-fast-forward is rejected using the remote-tracking
  ref as the lease. `--all` mirrors every `refs/heads/*` (also CAS-safe).
  `--force` overwrites the remote branch unconditionally (skips CAS);
  `--force-with-lease` overwrites only if the remote head still equals
  the last-seen tip (the two are mutually exclusive); `-f` is an alias of
  `--force`. When the remote head differs from the lease, a push without
  `--force` fails as a non-fast-forward before it uploads anything. A
  remote head that already equals the tip means an earlier attempt landed:
  the code push succeeds without advancing refs. The push reads the remote's head
  every time and never trusts the tracking ref alone, so a remote that lost
  the branch, for example one deleted and made again, gets it again. A
  push without `--force-with-lease` creates a branch the remote does not
  hold. `-u`/`--set-upstream` records the pushed remote as the
  branch's upstream even if one was already set. `--dry-run`
  resolves the push plan without contacting the remote, so it goes by the
  tracking ref. Every endpoint
  flows through the per-endpoint credential-trust gate, which is keyed on
  the resolved endpoint URL, never the remote name. On success `push`
  prints git's `To <url>` plus ref-update summary (or `Everything
  up-to-date`). `--format=json` emits one JSON object to stdout:
  `{"ok":true,"remote":"...","endpoint":"...","branch":"...",
  "remote_branch":"...","old":"<hex>|null","new":"<hex>","forced":<bool>,
  "up_to_date":<bool>,"steps":<n>,"attestations_pushed":<n>}` on success (`steps` is 0 when up to date, otherwise the number of branch
  advances the push took; `--all` reports the total plus `ref_count`), or
  `{"ok":false,"rejected":true,
  "branch":"...","error":"..."}` on a non-fast-forward (CAS) rejection
  (`{"ok":false,"error":"..."}` for any other failure).
  In a shallow repository a push checks that the remote head of the target
  branch is present and is an ancestor of the pushed tip inside the window,
  and fails with an error that names the shallow boundary before it uploads
  anything when it is not. A push of a new branch, a forced push over a
  remote that moved, and a push to an empty remote fail that way, so a push
  never leaves the remote without history it held (SPEC-SHALLOW §7).
  Push publishes locally authored envelopes only with `--attestations` or
  `push.attestations = true`. It also publishes when code is up to date.
  Fetched envelopes never publish again. Attestation failures warn while the code
  push succeeds. Publication is permanent; log compaction and removal need force
  permission on `refs/kit/attestmap`.
  On a V2 Connect remote, pushes at or above its advertised upload threshold
  open a signed ticket for each data pack and packmap node, then consume those
  tickets with the branch advance. A single advance carries one fewer data
  pack than the tickets the server allows per advance (six unless the server
  advertises another number). A push that needs more is split automatically along the branch's
  first-parent history into several advances, each moving the branch to an
  intermediate commit whose closure fits; nothing is uploaded ahead of its
  advance. **Every intermediate state is published**: the remote branch, its
  server hooks, receipts and lifecycle events all fire once per advance, and
  a failed push leaves the branch at the last published commit, which the
  error names. Run `kit push` again to resume from there (the
  remote-tracking ref follows each advance). The first advance uses your usual
  lease (or `--force`); every later one is a compare-and-swap on the previous
  advance's commit, even under `--force`. Before uploading anything, the
  client checks that your stored write grants cover every advance: a
  non-owner key needs `c` to create the branch (or `u`/`f` to update it), and
  an `f` grant for the later advances, on every server until indexed-mode
  `u`-only fast-forwards land; the owner key needs no grant. A push
  that would be refused midway is refused up front, with no advance
  published. A single commit or merge that cannot be split (a merge always
  lands whole) and still needs more packs than one advance carries is pushed
  with larger packs, up to the size the format and the server allow. One that
  does not fit even then is refused before any upload, naming the commit; ask
  the operator to raise the tickets per advance (or `max_pack_bytes`). On a terminal the
  progress line reads `Writing objects (step 2/5)`; piped, a
  `pushed step 2/5: branch now at <hex>` line follows each advance; `--quiet`
  prints neither. Large packs upload in parts. Receipt files in the
  repository's common `upload-parts/` cache let the next `kit push` resume
  the parts already accepted, provided the regenerated push plan is identical.
  After an interruption, run `kit push` again to resume; the message reports
  how many parts were saved.

  `--tags` pushes every local tag and nothing else; it conflicts with
  `--all`, a refspec and `-u`. `kit push <remote> <tag>` pushes one tag.
  A name that is both a branch and a tag is a usage error (exit 64); name
  `refs/heads/<n>` or `refs/tags/<n>`. A missing `refs/tags/<t>` exits 65.
  Each tag goes with its tag map `refs/kit/tagmap/<t>` (SPEC-TRANSPORT
  §7.2), which grafts on the nearest branch the remote holds, so a tag on a
  pushed commit uploads only its tag object and a lightweight one uploads
  nothing. The tags that share a branch upload once. Each tag prints one
  line: ` * [new tag]`, ` * [tag map]` when only its tag map was missing,
  ` + <old>...<new> (forced update)`, or ` ! [rejected] <t> -> <t>
  (<reason>)`. A remote tag with another value is refused unless `--force`
  or `--force-with-lease`; both condition on the value the push read. A push
  refuses an unsigned annotated tag (re-create it with `kit tag -s`, or push
  a lightweight tag), an annotated tag whose object names another tag. On a ticketed Connect remote, tags whose history
  needs more than one advance are refused: push the branch first, then the
  tags. A refused tag does not stop the others, and the push exits 1.
  `--format=json` prints `{"ok":<bool>,"remote":"...","endpoint":"...",
  "tags_pushed":<n>,"tags_rejected":<n>}`.

  `--delete <remote> <name>` deletes one remote branch or tag together with
  its chain ref, `refs/kit/packmap/<b>` or `refs/kit/tagmap/<t>`
  (SPEC-TRANSPORT §7.3). A short name is the remote's branch or tag of that
  name; a name the remote holds as both is refused, so name
  `refs/heads/<n>` or `refs/tags/<n>`. A branch is deleted only while it
  holds its tracking ref's value, and its tracking ref goes too; a branch
  with no tracking ref is refused (fetch first). A tag is deleted only while
  it holds the value the push just read. A remote branch that moved since
  the last fetch is not deleted, and the push exits 1. A tag the remote does
  not hold is an error; a branch the remote no longer holds, or a tag
  another writer deletes while this one runs, counts as deleted, and a
  branch's tracking ref goes. The local branch or tag stays. On
  success the push prints `To <url>` and ` - [deleted]         <ref>`. An
  S3 remote refuses every delete. `--delete` needs a ref and conflicts with
  `--all`, `--tags`, `--force`, `--force-with-lease` and `-u` (exit 64).
  `--dry-run` names the delete and contacts nothing. `--format=json` prints
  `{"ok":true,"remote":"...","endpoint":"...","deleted":"<ref>",
  "old":"<hex>|null"}`, where `old` is null when the ref was already gone,
  and under `--dry-run` `{"ok":true,"dry_run":true,"remote":"...",
  "endpoint":"...","delete":"<name>"}`.
- **Progress.** `clone`, `push`, `pull`, `fetch`, `add`, `checkout` and `gc`
  report completed work on stderr. Text shows the operation, counts, bytes
  and rate. Known totals also show a percentage and ETA. Unknown totals
  stay unknown. Stderr must be a terminal unless `KIT_PROGRESS=always`
  forces text or `KIT_PROGRESS=json` selects newline-delimited JSON.
  `--quiet` and `KIT_PROGRESS=never` suppress progress.

  Each JSON progress record has exactly these fields:

  | Field | Type | Meaning |
  |---|---|---|
  | `phase` | string | `download`, `closure`, `signatures`, `restore`, `push_planning`, `packing`, `unpacking`, `add`, `gc_mark` or `gc` |
  | `done` | unsigned integer | Completed objects or files; zero for byte-only work |
  | `total` | unsigned integer or null | Known object or file total |
  | `bytes` | unsigned integer | Accepted download bytes, hashed input bytes, uploaded pack bytes or reclaimed gc bytes |
  | `bytes_total` | unsigned integer or null | Declared download length, when available |
  | `elapsed_ms` | unsigned integer | Milliseconds since this operation began |

  Packing and unpacking counts accumulate across packs; their clock starts
  with the command. Each split-push advance restarts those counts and their
  clock. Other counts describe one operation. A new pack or a
  retry starts its byte count at zero. A changed `phase` starts its clock
  again, as does a retry or a new pack. Download lengths describe the current attempt. Skipped packs
  produce no download records. Progress is limited to ten updates per
  second, plus start and final counts. An error can leave a partial count;
  only the command's exit status indicates success. Command results and
  warnings retain their usual output; JSON progress records start with `{`.

- `kit serve [--idle-timeout-secs <secs>] [--max-session-secs <secs>] <path>` &mdash; internal SSH
  transport server. It speaks the kit-rpc SSH framing on stdin and stdout
  and has no other mode. It has no network listener. The engine is the
  `kit-serve` crate. The refs and packs are the files that `kit+file://`
  remotes use. `kit serve --root <dir> [--principal <hex>] [<ns>/<name>]`
  is the multi-repository form that a forge forces. The path names a
  `<NAMESPACE>/<NAME>` under `<dir>`. When the path is omitted, an
  `SSH_ORIGINAL_COMMAND` of exactly `kit serve <path>` supplies it. A bare
  name, an uppercase byte, `..`, an extra component or a symlinked component
  is refused. Only the Ed25519 owner of the namespace may write.
  `--principal` is a raw 32-byte key as 64 lowercase hex characters. It is
  the sshd configuration's assertion of the caller's key. The command reads
  it from argv alone, never from the environment. A session without it is
  read-only in root mode. A namespace that is an address has no key to match
  over ssh, so it is read-only. Plain mode, without `--root`, lets every
  session write. See SPEC-TRANSPORT §4.1 and
  [SSH-SECURITY.md](SSH-SECURITY.md) §5. Both forms hold a shared
  `serve.lock` in `<path>/.kit` for as long as the process is alive. Any
  number of concurrent `serve` processes may hold it at once. A local
  worktree-mutating command or `gc` run against that same path while the
  lock is held prints a warning to stderr and proceeds. It is not refused.
  This is detection, not coordination (SPEC-CONCURRENCY §3.1).

  `--idle-timeout-secs <secs>` (default `60`; `0` disables it) ends the
  session after that long without a byte from the client. It applies before
  the handshake, between requests and in the middle of an upload. The
  server discards the partial pack, answers `Error{INVALID_REQUEST, "idle
  timeout"}` and exits 76. An upload that keeps sending never trips the
  timeout, however slow it is. The timeout bounds only a *silent* client. A
  client that trickles bytes, or stops reading a download, is not idle. For
  those, `--max-session-secs <secs>` (default `0`, off) ends the process
  that long after it starts, whatever the client does, with exit 76. Set it
  above your longest legitimate clone or push. Both flags accept at most
  604800 (7 days). See [SSH-SECURITY.md](SSH-SECURITY.md) §4.

  The server serves refs only under `refs/` (SPEC-REFS §2). It refuses a
  read or write of any other name by name ("ref name must start with refs/
  …"). At startup, when no other `kit serve` process serves the root, it
  removes upload temp files (`packs/.<hex>.tmp.<pid>.<seq>`) that a crashed
  server left, once they are an hour old. It refuses a root marked
  `.kit/server-meta` (exit 78), because the refs of that root live in a
  database. A session may send at most 10,000 frames after `Hello`; the
  server refuses the next one with an error that names the limit. An
  unchanged fetch costs the frames of the branch and tag listings (one for each
  1,000 refs) plus at least two per branch, so one session fetches at most
  4,997 branches (SPEC-TRANSPORT §4.4). Each new annotated tag pushed alone costs two more
  frames, so a clone of about 5,000 of them fails the same way.

  `--http` and `--listen-enc` do not exist. `KIT_API_TOKEN` is sent as a
  bearer token by `kit+https://` remotes.
- `kit closure export <revision> [--history] [--branch <name>]
  [--since <rev>]... [-o DIR] [--force] [--format=json]` &mdash; write a
  full-disclosure closure of `<revision>`
  as `DIR/MANIFEST.mkcl` plus `DIR/<pack_key hex>.pack` files (raw-only
  v1 packs). Default mode is snapshot (the commit and its tree
  closure; parents referenced but not included); `--history` exports
  the full ancestry. Default `DIR` is `./<short id>.closure/`. Refuses
  to write into a non-empty directory without `--force`. This is not
  `kit git export`, which publishes refs to a git mirror; `closure
  export` is kit's native object-set disclosure (nearest git relative:
  `git bundle`). Status line: `closure: <mode>, <n> objects in <k>
  pack(s), <total> B -> DIR`. JSON: `{root, mode, packs: [{file,
  blake3, bytes}], objects, manifest}`, plus `branch` and `since` (an
  array of ids) when given.

  `--branch <name>` records the branch the root belongs to, so `kit
  clone` and `kit fetch` can read the export as a remote with that branch
  (see `kit fetch`). The root must be a commit. `--since <rev>` (history
  mode only, repeatable) writes an incremental export: only the objects
  that `<revision>` reaches and no `--since` commit reaches. A base must be
  a commit. Either flag writes manifest version 2 (SPEC-DISCLOSURE §7.3),
  which kit 0.11 cannot read; without them the manifest stays version 1.
  `--since` without `--history`, or an invalid branch name, exits 64.
- `kit closure verify <commit-id> [--from DIR] [--history]
  [--show-unreferenced] [--format=json]` &mdash; verify a closure. With
  `--from DIR`, reads `MANIFEST.mkcl` and every pack it names and
  checks them against a trusted 64-hex `<commit-id>` (not a revision).
  Without `--from`, checks the **local repository** (`<commit-id>` may
  be a revision; `--history` selects history vs snapshot); a corrupt
  on-disk object (its bytes no longer hash to its filename) is reported
  under `corrupt`, the same as a corrupt object in a served pack &mdash;
  local `closure verify` is an fsck-shaped check, not a hard read
  failure. Output: `ok: closure complete (<verified> objects, <mode>)`
  or `bad: closure incomplete: <m> missing, <c> corrupt` plus up to 10
  ids each; `unreferenced` is a note, not a failure, and &mdash; local
  mode only &mdash; is hidden unless `--show-unreferenced` is passed
  (the local store is expected to be a superset of any single commit,
  so a long unreferenced list is usually noise; `--from` always shows
  it). JSON has these fields (`root, mode,
  verified, complete, missing[], corrupt[{id, reason}],
  unreferenced[], unreferenced_checked`); `unreferenced` is `[]` in local
  mode unless `--show-unreferenced` is passed, and the unchecked streaming
  mode prints a note explaining how to opt in. Incomplete closures exit `65`
  (`DATAERR`).

  With `--from`, an incremental export lists the objects its bases reach
  as missing, unless the command runs in a repository that holds them; then
  those objects complete the walk and the export verifies.

  The store-less `--from`/pack mode can check unreferenced objects, while local mode streams only reachable objects by default and enumerates the whole store only with `--show-unreferenced`.
- `kit closure repair-indexes` &mdash; rebuild damaged or missing local pack
  indexes from verified packs. Run it from any worktree, even if no revision resolves.
  If a pack fails verification, fetch again from the remote that supplied it.
- `kit git export <dest> [--remote-name <name>] [--ref <ref>]...
  [--no-attest] [--algorithm <alg>] [--signer <kind>] [--passthrough] [--json]`
  &mdash; deterministic **one-way** export of
  branches and tags to a git mirror
  ([`SPEC-GIT-BRIDGE`](specs/SPEC-GIT-BRIDGE.md)). `<dest>` is a git URL or
  a local path (a missing/empty local path is initialized bare);
  `--remote-name` defaults to `mirror`, and `--ref` takes full names
  (`refs/heads/...` / `refs/tags/...`).
  Translation is byte-deterministic: the same history yields the same
  git SHA-1s on every machine, and kit-only fields (signer,
  signature, identity, annotation slots) ride in `kit-*` commit
  headers so the original signed objects are reconstructible. Refs a
  conformant bridge cannot represent (git-illegal names, remix
  ancestry, non-canonical chunking) are skipped per-ref with a
  warning; an export where everything was skipped exits non-zero.
  A shallow repository cannot be exported, since the translation needs
  the history from the roots: the export exits `64` (`USAGE`) before it
  touches `<dest>`, with a hint to run `kit fetch --unshallow`
  (SPEC-SHALLOW §10).
  Pushes use per-ref `--force-with-lease` from recorded state under
  `.kit/git/<name>/`; kit-side history rewrites mirror as
  force-pushes. Unless `--no-attest`, each exported head gets a
  signed `git-bridge/v1` DSSE attestation (saved like `kit attest`,
  published on the mirror's `refs/kit/attestations` ref &mdash; fetch it
  with an explicit refspec; git clones skip it by default).
  Attestation signing uses the same signer resolution as `kit
  attest` (`--algorithm`/`--signer` flags, else config defaults), so
  a signing key must exist unless `--no-attest`. Branch deletion
  never propagates (export is add/update-only), and each plain-export
  `--remote-name` state dir is bound to one destination and one
  direction (fork-mode state dirs lease against a fresh observation
  per push and are not destination-bound); bidirectional sync does
  not exist.
- `kit git import <url> [<dir>] [--remote-name <name>] [--key <path>]
  [--json]` &mdash; import a git upstream as an **importer-signed downstream
  fork** ([`SPEC-GIT-IMPORT`](specs/SPEC-GIT-IMPORT.md)). With `<dir>`:
  init a fresh kit repo, import all branches/tags, and check out the
  upstream default branch. Without: add the upstream to the current
  repo as `refs/remotes/<name>/*` tracking refs plus tags. Every
  translated commit/tag is signed by a DEDICATED import key
  (`.kit/keys/git-import.key`, generated on first use and pinned per
  state dir &mdash; collaborative tracking requires sharing it; a different
  key produces an unrelated fork). Original authorship rides in the
  author identity; original git bytes are retained under
  `.kit/git/<name>/` with a `git-import/v1` attestation per head.
  Unrepresentable refs skip per-ref with warnings (submodules,
  kit-illegal names, historic-mode trees in fork state dirs).
  Upstream history imports once per (key, upstream); hashes are a
  function of the import key by design. Plain `git export` toward an
  imported-from upstream is refused (the origin guard); export to new
  mirrors works normally. Expect total disk ≈ 2–3× the upstream
  `.git` (staging mirror plus translated store).
- `kit git fetch [--remote-name <name>] [--key <path>] [--json]` &mdash; fetch
  new upstream
  commits into the tracking refs and imported tags (a force-pushed
  upstream moves tracking refs with a loud warning; a tag you moved
  locally is never clobbered &mdash; fetch warns and leaves it). `--key` points
  at the import signing key (default: the pinned key file), and `--json`
  emits machine-readable JSON on stdout. `kit git pull [--remote-name
  <name>] [--key <path>] [--json]` additionally
  fast-forwards the current branch; divergence refuses with the
  executable hint (`kit merge <name>/<branch>` &mdash; imported history is
  ordinary kit history, integrated natively).
- `kit git export --passthrough --remote-name <import-name> <fork-url>`
  &mdash; **fork mode** (SPEC-GIT-BRIDGE §14): publish an imported repo as a
  true git fork. Imported objects re-emit their ORIGINAL sha1s; only
  native commits on top translate, so the pushed branch sits directly
  on the upstream commits and PRs/merge-bases work. Upgrades the
  import state to direction `fork` (sticky); plain export under that
  name is then refused, while `git fetch`/`pull` keep working.
- `kit git verify [--remote-name <name>] [--fork-audit] [--ref <ref>]...`
  &mdash; audit recorded bridge state against the local store:
  bridge-translated objects shallow-verify (SPEC-GIT-BRIDGE §10) and
  must reconstruct to their mapped twin; imported objects must have
  retained raw bytes hashing to their sha1 and a twin signed by the
  pinned importer key. `--fork-audit` (§14.3) additionally re-derives
  every tree/blob referenced by bridge commits from its kit twin and
  requires the exact sha1. Exits non-zero listing each failing object;
  unsigned (all-zero-signature) objects also fail, reported as a count
  ("unsigned", never "tampered" &mdash; SPEC-GIT-BRIDGE §10).
- `kit git status` &mdash; one block per `.kit/git/<name>/` state dir:
  direction, recorded source/dest, pinned importer key, tracking refs
  (import) and lease positions (export), staging health.
- `kit git format-patch <A..B> [-o <dir>] [--stdout]` &mdash; render
  native commits as `git am`-able mbox patches (oldest first, merges
  skipped) &mdash; the contribution path that needs no writable fork. A
  single rev means `<rev>..HEAD`; for example,
  `kit git format-patch upstream/main -o patches/`. A commit of either side
  of the range that is missing, corrupt or not a commit fails the command
  before it writes a patch. Both sides of the range together may read at
  most 1,000,000 commits; a range that would read more fails with an error
  that names the limit, before it writes a patch.

  The `git-bridge` feature, on by default, provides the `kit git`
  subcommands. They shell out to `git`.

Agent integration:

- `kit mcp [--repository <path>]` &mdash; start a Model Context Protocol
  server on stdio so MCP clients can drive local
  kit repositories through structured tool calls instead of raw shell.
  Exposes a conservative tool surface: status / diff (unstaged, staged,
  vs target) / log / show / branch / cat-file inspection, staging
  (`add`, unstage), signed `commit`, branch create/checkout, `init`,
  `keygen` (ed25519 commit key, or secp256k1/p256 attestation keys),
  plus the differentiators &mdash; `verify` (signature check), `attest`
  (DSSE; supports `algorithm` and `repo-key`/`keystore` signer), and
  `verify-attest` (trust-roots-gated, with an `algorithm` filter). Every
  tool takes an explicit `repo_path`; `--repository <path>` confines all
  calls (symlink resolved) to that root. The server runs **no network
  operations** (push/pull/fetch/clone are not exposed), performs no
  history surgery (merge/rebase/cherry-pick are not exposed), and
  **never passes `-f`/`--force`** &mdash; kit's data-loss guards stay in
  force, and a "refuses without -f" error is surfaced to the agent
  verbatim. Additional guardrails specific to the agent threat model:
  a predicate file passed to `attest` must resolve **inside** the repo
  (no reading outside files into a signed attestation), a `trust_roots`
  path passed to `verify-attest` must resolve **outside** the repo (a
  hostile clone's in-repo `.kit/attest-trust-roots.toml` can never be
  selected via the MCP &mdash; see THREAT-MODEL §"Trust-roots scope"), and the
  external/multi-signer attestation controls are intentionally omitted
  because they can direct subprocess execution (use the `attest` CLI for
  that flow). `initialize` must precede tool calls. Tool results carry
  the child command's output and its sysexits code on failure. Set the
  MCP client's server command to:

  ```sh
  kit mcp --repository /path/to/repo
  ```

  A build with the `mcp-v2` feature also serves streamable HTTP with
  `--http <addr>`. The listener refuses to start without a bearer token.
  Put the token in a file and pass `--token-file <path>`. The file
  must hold only the token, must have at most 4096 bytes, and must not
  be readable by group or others. You can set `KIT_MCP_TOKEN` instead.
  Setting both is an error. No option takes the token on the command
  line, because other users can read a command line.
  `--unsafe-allow-any-http-peer` turns the check off. Use it only for
  local development.

Grants, epochs and repository visibility ([SPEC-WRITE-GRANTS](specs/SPEC-WRITE-GRANTS.md)):

A *grant* is a statement signed by a namespace owner that lets a grantee's key
read or write repositories in that namespace on a deployment. `kit grant`
manages the grants **you hold**; the store is a directory of files under the
user config directory. It only holds client-side grants; it does not
register grants on a server.

- `kit grant create --cap CAP --grantee HEX (--repo NAME | --all)
  [--refs PATTERN=FLAGS]... [--audience ORIGIN]... [--ttl DURATION]
  [--epoch N | --offline] [--namespace NS] [--remote REMOTE] [--store]`
  &mdash; create an owner-signed grant and print its header (give it to the grantee).
  `CAP` is `read`, `read,write` or `write` (`write,read` is accepted and spelled
  canonically). `--refs` is `pattern=flags` with flags from `cufd`, required with
  write and not allowed with read (a server without indexed mode cannot check a
  fast-forward, so it applies an update to an existing ref only under `f`: use
  `cuf`, not `cu`, for pushes that move a branch); audiences, ref scopes and flags are sorted and
  deduplicated. `--ttl` is at most `30d` (default `7d`). The epoch defaults to the
  remote's current one (`GetGrantEpoch`) or `0` with `--offline`; the audience
  defaults to the trusted remote's origin. `--store` also adds it to your own store.
- `kit grant add [--remote REMOTE | --offline] <file|->` &mdash; verify a grant
  header's owner signature and add it to your grant store. Idempotent on the same
  grant id. Anything the verifier rejects is refused with the rule named. It then
  makes one short attempt to ask the trusted (or `--remote`) deployment for the
  namespace's epoch and warns when the grant's epoch is above it (see the epoch
  rule below); if that check fails it warns and stores anyway, and `--offline`
  skips it.
- `kit grant list [--check] [--remote REMOTE] [--json]` &mdash; id, namespace,
  scope, capabilities, ref scopes, audiences, epoch, expiry and status
  (`valid`, `expired`, `not yet valid`). `--check` asks the trusted (or named)
  remote for each namespace's epoch and marks `stale epoch` / `future epoch`, only
  for grants whose audiences include that remote (others are `unchecked`).
  It never contacts an origin that a grant file merely names.
- `kit grant revoke <remote> [--namespace NS] [--audience ORIGIN]... [--prune]
  [--timeout DURATION]` &mdash; sugar for `kit epoch bump --by 1`. It first lists
  the local grants the bump invalidates, and afterwards prints how to reissue.
  A grant that also lists an audience the bump does not cover stays valid there:
  it is listed as "still valid at ..." and kept. `--prune` deletes only the grants
  every audience of which the bump covers, once it succeeds.
- `kit epoch show <remote> [--namespace NS] [--json]` &mdash; the epoch the remote
  stores for a namespace (0 if never set).
- `kit epoch bump <remote> [--by N] [--namespace NS] [--audience ORIGIN]...
  [--timeout DURATION] [--json]` &mdash; raise the epoch by `N` (1 to 1024,
  default 1), revoking every grant issued at a lower epoch. The statement is signed
  once. While the server answers `unavailable` with `Retry-After`, `bump` waits
  (1 to 60 s per wait) and re-sends the **identical statement**, up to
  `--timeout` (default `5m`). Ctrl-C cancels and says the bump may still finish on
  the server; check `kit epoch show` before running it again, because a new run
  signs a new statement and would raise the epoch again.
- `kit visibility set <remote> public|private [--statement] [--audience ORIGIN]...
  [--timeout DURATION]` &mdash; switch a repository between public and private.
  By default it is a signed request with the repository signing key
  (`transport_auth = envelope`, a trusted remote, and the owner's key). With
  `--statement` it sends an owner-signed `kit-repo-visibility:v1` statement
  with no envelope, which any owner scheme can sign.

Cloning a private repository: a Connect clone with `transport_auth = envelope`
signs with `signing_key`, which defaults to the repository-relative
`.kit/keys/default.key`. A fresh clone has no such file, so set a user-level
`signing_key` (or `signer = keystore`) before cloning.

Signing flags (`grant create`, `epoch bump`, `grant revoke`, `visibility set
--statement`): the owner signs with the kit signing key (`ed25519`, the
default; the namespace is `ed25519-<pubkey>`) or, with `--scheme
secp256k1-eip191`, with a software-keystore secp256k1 key (`key.secp256k1_ref`;
the namespace is its `0x` address). A wallet or authenticator signs by import:
`--print-statement` writes the exact statement bytes to stdout (the digest or
challenge to sign goes to stderr); then rerun with `--statement-file <that
file>` and either `--signature <hex>` (65 bytes `r‖s‖v`, `v` of 0, 1, 27 or 28,
a high `s` is normalized) or `--webauthn-assertion <file>` (JSON with base64url
`publicKey` (x‖y), `authenticatorData`, `clientDataJSON` and `signature`, DER or
low-`s` raw). A `webauthn-p256` import is refused unless the user config pins the
relying party with `grant.webauthn_rp = <rp_id> <origin>...`. Every header is
verified locally before it is stored or sent.

How a held grant is used: `kit push`, `pull`, `fetch` and `clone` attach the best
grant from your store to each signed request, for the key that signs them. Among
the grants valid for the request, the **higher epoch wins**, then the most
specific repository and ref scope, then the latest expiry, then the greater
header bytes. A grant pre-issued for epoch *e*+1 therefore outranks a live
epoch-*e* grant until the owner raises the epoch. A **write-only grant never
implies read on a private repository** (only `GetReceipt` accepts it). Each signed
read may prompt for a signature when your key needs a touch or a passphrase.
Epochs are per deployment, so a grant lists the audiences it is valid at.
The grant store directory is never followed through a symlink: if
`$XDG_CONFIG_HOME/kit/grants` is a symlink, kit refuses it rather than trust
where it points. Files are read without following symlinks and only files named
`<64 hex>.grant` are considered.

Config / keys / version:

- `kit keygen` &mdash; generate a new Ed25519 signing keypair.
- `kit key generate [--backend B] [--label L] [--algorithm ALG]` &mdash; generate
  a signing key in a keystore backend. `ALG` is `ed25519`, `secp256k1`, or
  `p256`; default is `ed25519`.
- `kit key list [--backend B] [--json]` &mdash; list keys visible to a backend.
- `kit key import --algorithm ALG (--hex HEX | --file PATH) [--backend B]
  [--label L]` &mdash; import 32 bytes of signing key material where the backend
  allows import.
- `kit key export [--backend B] [--label L] [--algorithm ALG]
  --unsafe-print-secret` &mdash; export extractable key material. Non-extractable
  backends fail closed.
- `kit key delete [--backend B] [--label L] [--algorithm ALG] --yes` &mdash; delete
  exactly one backend key where deletion is supported.
- `kit config [--format=json]` &mdash; show all configuration values.
  `--format=json` emits a flat JSON object with every known key.
- `kit config <key> [--format=json]` &mdash; show one value.
- `kit config --unset <key>` &mdash; remove a configuration value. Deletes
  from whichever scope a `set` of that key would use &mdash; the repo layer
  (`<repo>/.kit/config`) for a repo-safe key, or the user-scoped layer
  (`$XDG_CONFIG_HOME/kit/config`) for a `REPO_FORBIDDEN_KEYS` key &mdash;
  unless overridden by `--local`/`--global`. Idempotent: unsetting an
  already-absent key is a silent success (like `rm -f`), not an error;
  only an unknown key name is rejected. Takes no positional arguments.
- `kit config [--local|--global] <key> <value>` &mdash; set a configuration
  value, or `--unset <key>` to remove one. `--local` forces the
  repo-scoped layer (refused for a `REPO_FORBIDDEN_KEYS` key, which can
  never live in a clone-traveling repo config); `--global` forces the
  user-scoped layer even for an otherwise repo-safe key. **Put
  `--local`/`--global` before `--unset`** (`kit config --global --unset
  <key>`, not `--unset --global <key>`) &mdash; like any clap value-taking
  option, `--unset` consumes the very next token as `<KEY>`, so a flag
  placed between `--unset` and the key is swallowed as (invalid) key
  text rather than parsed separately. The two flags
  are mutually exclusive; neither is needed for the common case, where
  scope is chosen automatically by whether the key is in
  `REPO_FORBIDDEN_KEYS`.
- `kit config chunker [<chunker>]` &mdash; show or set the chunker that
  cuts large files in this repository: `fastcdc-v1` or `fastcdc-v2`. The
  value lives in `.kit/chunker`, not in `.kit/config`, and does not travel
  with a clone. A repository without it uses `fastcdc-v1`, so repositories
  created by kit 0.12 and older keep cutting as before; `kit init` sets
  `fastcdc-v2`, and `kit clone` copies the chunker of the first chunked
  file at the cloned HEAD (`fastcdc-v2` when there is none). A change
  applies to files stored afterwards; stored files keep their ids, and
  `kit status` does not report them as modified. `--global` and `--unset`
  are refused. A repository whose `.kit/chunker` names a chunker this kit
  does not know refuses to open; update kit. Exports through the git
  bridge record the chunker per commit (SPEC-GIT-BRIDGE §6.1).
- `kit config --get-regexp <regex>` &mdash; print `<key> <value>` for every
  key with a value whose name matches `<regex>`, such as
  `kit config --get-regexp alias.`. It exits `1` when nothing matches, as
  git does.
- `kit config alias.<name> <args>` &mdash; define an alias: typing
  `kit <name> [<more>...]` runs `kit <args> [<more>...]`. Aliases live in
  the user config only, so the set goes there automatically; a repository
  config or a `-c alias.<name>=...` override that sets one is ignored with a
  warning, and `--local` is refused. `<args>` splits at spaces, and a
  `"..."` or `'...'` quoted part stays one argument (inside double quotes,
  `\"` and `\\` stand for `"` and `\`). A value that starts with `!` is
  refused: kit aliases never run a shell. An alias whose name is a built-in
  command is ignored, with a warning when you set it, and an alias whose
  expansion starts with another alias is an error (exit `64`). Names are
  letters, digits and `-`, and match without regard to case.
- `kit config <key> <value>` &mdash; set a configuration value. Config
  **section** and **variable** names are matched **case-insensitively**
  (canonicalized to lowercase), like git &mdash; so `user.Name`, `USER.EMAIL`,
  etc. resolve to the same key as their lowercase form, in both this
  command and the config-file parser. **Subsection** names &mdash; the middle
  segment of `remote.<name>.url` or `branch.<branch>.remote` &mdash; stay
  **case-sensitive** (git semantics), so a remote added as `Origin` is not
  silently folded to `origin`.
- `kit self update [--version <tag>] [--check] [--allow-downgrade]
  [--format human|json]` &mdash; update this binary in place from a
  GitHub Release. The update fails closed. It runs `cosign verify-blob`
  on the archive with its `.cosign.bundle` asset. The bundle must come from
  the release workflow of this repository at the exact tag being
  installed. A signature for another tag fails. It then
  checks the `.sha256` asset. A release that lacks either asset is
  refused. `cosign` must be on `PATH`. No option skips these checks. The
  command runs no downloaded code before both checks pass. Only **installer-managed** binaries are updated:
  the `.kit-installed-tag` receipt written by `install.sh` must sit
  next to the (canonicalized) executable, and the global
  `$KIT_STATE_DIR/installed-tag` (default `~/.local/state/kit`) must
  agree with it when present. Homebrew/cargo installs are refused with
  channel-specific guidance (`brew upgrade kit`,
  `cargo install --locked kit-bin`). Both receipts are rewritten
  after a successful swap, in the installer's exact format, so
  installer and updater stay interchangeable.
  - `--check` &mdash; only report whether an update is available (works for
    any install method; compares against the running binary's own
    version); exits 0 either way, and `--format json` carries the
    machine-readable bit (`status: up-to-date | update-available`).
  - Downgrade policy mirrors `install.sh`: resolving `latest` never
    downgrades; an explicit `--version` pin may downgrade only with
    `--allow-downgrade`, loudly.
  - The staged binary must pass a pre-swap self-check (`version` must
    emit exactly `kit <X.Y.Z>`); the swap is a same-directory atomic
    rename. Group-/world-writable install dirs are refused (installer
    parity).
  - Environment: `GH_TOKEN`/`GITHUB_TOKEN` (API bearer; optional,
    raises the unauthenticated GitHub API rate limit), `KIT_STATE_DIR`,
    `KIT_SELF_UPDATE_API_BASE` (test/mirror override).
  - There is **no background update check** &mdash; the command only ever
    acts when invoked.
- `kit version` &mdash; print the version. Emits exactly `kit <X.Y.Z>\n`.
  The top-level `kit --version` / `kit -V` flags are aliases of this
  subcommand and emit the identical string. Note this is `kit <X.Y.Z>`,
  not Git's `git version <X.Y.Z>` form &mdash; an intentional, documented
  divergence (the string is pinned by packaging asserts).

## Ignore files

kit reads ignore patterns from **both** `.gitignore` and `.kitignore` at
every visited directory. Patterns are relative to their file’s directory.
Deeper files win; an excluded directory cannot be re-included from below.
`.gitignore` is applied first and `.kitignore` last, so
under gitignore's last-match-wins rule a repo's own `.kitignore` can override
(including re-include via `!`) rules from `.gitignore` in the same directory. Matching is honored
by `add`, `clean`, `ls-files --others`, `restore`/`checkout`, and the
worktree tree-builder.

Matching is **path-relative** and follows the gitignore semantics for this
v1 subset:

- A pattern with no `/` (other than a trailing one) matches at **any depth**
  (`*.log` matches `a/b/c.log`). A pattern containing a `/` &mdash; including a
  leading `/` &mdash; is **anchored** to its ignore file’s directory (`/foo` matches only the
  top-level `foo`; `src/gen` only that path).
- `*` and `?` match within a single path segment; `[abc]`, `[a-z]`, and
  `[!abc]` character classes are supported; `\` escapes the next character.
- `**` as a whole segment crosses `/`: leading `**/` and middle `/**/` match
  zero or more directories, and a trailing `/**` matches everything *inside*
  a directory.
- A trailing `/` restricts a pattern to directories. A leading `!` negates
  (last match wins); `\#` / `\!` escape a leading `#` / `!` to a literal.
  Trailing unescaped spaces are trimmed.
- `.kit` and `.git` are always ignored (matched on the basename, ASCII
  case-insensitively).

Global patterns come from `$XDG_CONFIG_HOME/git/ignore`, or
`~/.config/git/ignore` when `XDG_CONFIG_HOME` is unset. `.kit/info/exclude`
overrides the global file, and per-directory files override both.
kit does not read Git config or `core.excludesFile`.

**Deferred (documented non-goals for now):** escaped trailing spaces.

## Divergences from Git

kit's local commands intentionally diverge from Git in a few places.
These are documented behaviors, not bugs:

- **Human output goes to stderr; stdout is reserved for porcelain/data.**
  kit's command summaries (`commit`/`merge`/`push`/`status` …) are
  shaped like git's but are written to **stderr**, so `kit status` and
  friends stay empty-on-clean in a pipeline and stdout carries only
  machine output (`--porcelain`, `rev-parse`, `rev-list`, …). git puts
  some of these on stdout; kit keeps its stderr convention.
- **Object ids in human output are 64-hex BLAKE3 prefixes**, not git's
  40-hex SHA-1 &mdash; the inherent hash-length divergence. Output otherwise
  matches git's shape (for example, `To <url>` plus `<old>..<new>  main -> main`,
  `[main <hash>] <subject>` plus diffstat, `Fast-forward`).
- **git's object-count / delta-compression progress lines**
  (`Enumerating/Counting/Compressing objects`, `Total N (delta D)`) are
  **not** emitted. `clone`/`push`/`pull`/`fetch` stream an honest
  `Writing objects: N objects, B bytes` / `Unpacking objects: N objects`
  progress line &mdash; real counts only; see "Transfer progress"
  above.
- **`kit remote`** lists remote **names only** (git-shaped); use
  `kit remote -v` for `<name>\t<url> (fetch)`/`(push)`.
- **`kit log --author`/`--grep` are plain substring matches, not
  regexes.** git's `--author`/`--grep` default to POSIX extended-regex
  matching against a free-text `Name <email>` header; kit identities are
  opaque (Ed25519 keys, `mid:N` numbers, DID keys), so a regex engine
  would buy little for the common case. A literal substring (the typical
  `--author=me` / `--grep=fix:` usage) behaves the same either way.
- **`kit log --since`/`--until` use a small, explicit date grammar, not
  git's `approxidate`.** Accepted forms: `@<unix-seconds>`,
  `now`/`today`/`yesterday`, `<N> <unit> ago`, `YYYY-MM-DD`, and
  `YYYY-MM-DD HH:MM:SS` / `YYYY-MM-DDTHH:MM:SS[Z]` (UTC). git's fuzzier
  natural-language forms (`last Tuesday`, `3am`, `noon`) are not accepted.
- **`kit status --porcelain=v2`** matches git's format except that object
  ids are full 64-hex BLAKE3 (git's are 40-hex SHA-1). A staged rename
  emits a `2` record with git's score (`R100`, `R90`); `--branch` header
  lines are not emitted.
- **A shallow clone or fetch takes no tags**, and a file or S3 remote cannot
  serve one. When a fetch fills the commits a remote added past the depth, it
  may take a few commits below the old boundary, where git stops exactly at
  the commits it holds (SPEC-SHALLOW §8.4).
- **`kit blame --ignore-rev-precise` (opt-in) is a content-addressed
  refinement of `--ignore-rev` fall-through, not git's positional guess.**
  git's `--ignore-rev` pairs a changed hunk's k-th added line with its k-th
  removed line purely by position; kit hashes line content, so it can
  identify a fallen-through line's true surviving origin across a
  reformat/reorder &mdash; including cases the positional pass leaves credited
  to the noise commit as a "genuine insertion" because its own hunk has no
  local counterpart. The **default** `--ignore-rev` fall-through is
  unchanged and stays byte-identical to git; `--ignore-rev-precise` must be
  passed explicitly (and requires `--ignore-rev`/`--ignore-revs-file`).
- `kit reset [--soft|--mixed|--hard] [-f] [<commit>]` &mdash; `--soft` moves
  HEAD only; `--mixed` (the default) also resets the index; both leave the
  worktree untouched. Every mode but `--soft` also ends a merge, cherry-pick
  or revert in progress and drops the record of a pull that stopped before
  its restore. `--hard` additionally resets the worktree to the
  target tree &mdash; overwriting tracked-file changes and removing tracked
  files the target drops. Untracked files are kept (like git), **except**
  an untracked path that *collides* with one the target writes. As a
  safety divergence, `--hard` **refuses** (without `-f`/`--force`) when
  discarding would lose locally-modified or staged content, or overwrite
  such a colliding untracked path; with `-f` it is overwritten. git's
  `reset --hard` discards silently. The guard re-checks each dropped path
  directly, so it also covers a tracked file that matches an ignore rule
  (`.gitignore`/`.kitignore`). `<commit>` defaults to `HEAD`.

### Renames and recovery

`kit clean` and `kit reset --hard` require `-f` before discarding work.
`status`, `diff`, `show` and `log -p` or `log --stat` detect renames by
similarity. Merge, cherry-pick, revert and rebase follow renames when
applying edits. A rename on one side and a deletion on the other produce
a conflict.

If a merge, cherry-pick or revert published its commit but stopped
before clearing the operation state, `--abort` and `--continue` keep that
commit and clear the stale state. Check the branch tip before choosing
how to undo a completed change. See [publication and recovery](specs/SPEC-OBJECTS.md#10-storage).

## Config keys

Stored in `.kit/config` as `key = value` lines. Kit refuses to load a config
file that has an unknown key, a line without `=`, or a malformed value. The
error names the file and the line.

Security-sensitive keys are **user-scoped only**. Kit warns and ignores them
if a repo's `.kit/config` sets them (a hostile repo must not be able to
redirect signing or trust).
Those keys &mdash; `user.identity`, `signing_key`, `signer`, `key.*`, `attest.*`,
`ssh.*`, `trusted_remote_endpoint`, `admission_helper`, `grant.webauthn_rp`,
`alias.<name>` and `remote.<name>.admission_headers` &mdash; live in the user config
(`$XDG_CONFIG_HOME/kit/config`); set them with `kit config <key> <value>`,
which routes them to the user scope automatically.

| Key | Value | Default | Notes |
|-----|-------|---------|-------|
| `user.identity` | hex Identity | unset | **User-scoped only**; see below |
| `signing_key` | path | `.kit/keys/default.key` | Ed25519 seed file; **user-scoped only** |
| `default_branch` | name | `main` | Branch for `kit init` |
| `remote_endpoint` | URL / path | empty | Set via `kit remote add` |
| `remote_bucket` | name | empty | For s3 remotes |
| `remote_type` | `file` / `http` / `s3` / `ssh` / `memory` | auto | |
| `transport_auth` | `bearer` / `envelope` | `bearer` | Write-auth mode for `kit+https://`/`kit+http://`; `envelope` additionally Ed25519-signs writes with the commit-signing key (see `signer`/`signing_key`/`key.ed25519_ref`) |
| `http.sslCAInfo` | PEM certificate file path | unset | User-scoped only. Additional trust certificates for native Connect HTTPS remotes only. `KIT_SSL_CA_FILE` takes precedence. See [HTTPS certificate trust](#https-certificate-trust). |
| `admission_helper` | absolute executable path | unset | User-scoped; invoked once for a 402 on a trusted remote. Its stdin includes untrusted server challenge content. The helper decides whether and how much to spend. |
| `remote.<name>.admission_headers` | comma-separated HTTP header names | empty | User-scoped additions to the admission helper's request allowlist; hard-reserved names are refused. |
| `ssh.strict_host_key_checking` | `yes` / `no` / `accept-new` | inherit | User-scoped only |
| `ssh.user_known_hosts_file` | path | inherit | User-scoped only |
| `ssh.identity_file` | path | inherit | User-scoped only |
| `alias.<name>` | kit arguments | unset | User-scoped only. See `kit config alias.<name>` above. |
| `rebase.updateRefs` | `true` / `false` | `false` | Repo or user config. `true` makes `kit rebase` move the branches stacked on the rebased commits, as `--update-refs` does; `--no-update-refs` overrides it |
| `rebase.autosquash` | `true` / `false` | `false` | Repo or user config. `true` makes `kit rebase -i` arrange `fixup!` and `squash!` commits as `--autosquash` does; `--no-autosquash` overrides it. It does not apply to a rebase without `-i`, as in git 2.44 and later |
| `rerere.enabled` | `true` / `false` | `false` | Repo or user config. `true` records conflict resolutions and replays them; see `kit rerere` |
| `rerere.autoUpdate` | `true` / `false` | `false` | Repo or user config. `true` stages a replayed resolution as well as writing it |
| `gc.rerereResolved` | days | `60` | Repo or user config. `kit rerere gc` deletes entries whose resolution is older |
| `gc.rerereUnresolved` | days | `15` | Repo or user config. `kit rerere gc` deletes unresolved entries that are older |
| `gc.auto` | `true` / `false` | `true` | Repo or user config. `false` turns off the automatic local pack maintenance step of `commit`, `fetch` and `pull`. Kit 0.9 and older reject the key in a repository config |
| `signer` | `file` / `keystore` | `file` | User-scoped commit signing source |
| `key.backend` | backend name | `software` | User-scoped default for `kit key` |
| `key.default_ref` | `<backend>:<label>` | `software:default` | User-scoped fallback key ref |
| `key.ed25519_ref` | `<backend>:<label>` | `software:default` | User-scoped Ed25519 ref |
| `key.secp256k1_ref` | `<backend>:<label>` | `software:default-secp256k1` | User-scoped secp256k1 ref |
| `key.p256_ref` | `<backend>:<label>` | `software:default-p256` | User-scoped P-256 ref |
| `attest.signer` | `repo-key` / `keystore` / `external` | `repo-key` | User-scoped attestation signer |
| `grant.webauthn_rp` | `<rp_id> <origin>...` (repeatable; `\|` separates entries in one value) | unset | User-scoped only. Pins the `WebAuthn` relying parties `kit grant`/`epoch`/`visibility` accept for `webauthn-p256` signatures; unset refuses them |

Implemented keystore backends are `software`, `software-raw`, `macos-keychain`,
and `linux-secret-service`. The OS backends require the matching target and
feature. `systemd-creds` and `yubikey` are reserved names that return
`BackendUnavailable`. Security-sensitive selector keys are ignored from
repo-local config; set them in
`$XDG_CONFIG_HOME/kit/config` or with explicit command flags.

### HTTPS certificate trust

For a private or local kit remote over Connect HTTPS (`kit+https://`),
supply a PEM file containing the CA certificates you trust:

```sh
kit config --global http.sslCAInfo /absolute/path/to/local-ca.pem
# Override the configured file for one command:
KIT_SSL_CA_FILE=/absolute/path/to/other-ca.pem kit fetch origin
```

`http.sslCAInfo` is user-scoped only. A repository file and a `-c` override
cannot set it, because a repository must not add trust roots. `KIT_SSL_CA_FILE`
overrides the configured value.
Configured relative paths start at the repository root; `~/` expands against
`HOME`. An environment file path is used as supplied.
The selected file adds certificates to the bundled Mozilla roots; certificate-chain
and hostname verification remain enabled. A missing, unreadable, empty,
or malformed selected file is a hard error. Keep private keys out of the
CA file; it contains certificates only.

For Connect remotes, these settings cover HTTPS RPCs, pack uploads, and
downloads. The self-updater uses the OS trust
store and the release checksum when present; it does not read
`KIT_SSL_CA_FILE` / `http.sslCAInfo`. S3 remotes accept `KIT_SSL_CA_FILE`
for both metadata requests and pack uploads. It adds roots to the system trust store and keeps certificate-chain
and hostname verification enabled. S3 does not read `http.sslCAInfo`. Wasm/browser
certificate trust is unchanged.
The key shares its spelling with [Git's CA-file setting](https://git-scm.com/docs/git-config#Documentation/git-config.txt-httpsslCAInfo);
kit uses its own `KIT_SSL_CA_FILE` environment variable.

### Admission helper

The admission helper's stdin carries raw `headers["www-authenticate"]`
field values. One value can contain several challenges when the server's
platform combines repeated fields. Helpers MUST parse each value as an
RFC 9110 §11.6.1 challenge list, preserve challenge order, and distinguish
list separators from commas within auth-params and quoted strings.
The separate typed `challenges` array remains available. kit forwards
the raw fields without splitting them.

### `user.identity`

The commit author Identity, encoded as `[kind:u8][len:u16 LE][bytes]`
in lowercase hex per `docs/specs/SPEC-OBJECTS.md §9`. Accepted shorthands at
parse time:

```
user.identity = ed25519:<64-char-hex>   # kind=0x01, 32-byte pubkey
user.identity = mid:<u64 decimal>       # kind=0x03, 8-byte LE opaque
user.identity = <raw-hex>               # already-encoded Identity
```

When unset, the CLI derives an Ed25519 Identity from the signing key's
public key at commit time. Most users don't need to set this.

### `ssh.*`

Thin overrides for the `ssh` child process spawned by the SSH
transport. Empty string (`""`) means "do not pass the flag; inherit the
user's `~/.ssh/config` default". See `docs/SSH-SECURITY.md` for the
recommended trust model.

## URL schemes

`kit remote add <url>` accepts the strict `kit+<scheme>://...` form
only. Anything else is hard-rejected:

```
error: invalid remote URL '<input>': must start with 'kit+<scheme>://'
hint: URL must start with kit+<scheme>:// (e.g. kit+https://, kit+ssh://, kit+file://, kit+s3://, kit+closure://)
```

Accepted schemes:

| Scheme | Form | Use |
|--------|------|-----|
| `kit+file` | `kit+file:///abs/path` | local filesystem mirror |
| `kit+https` | `kit+https://host[:port][/path]` | ConnectRPC gateway (for example, VCS Worker) |
| `kit+s3` | `kit+s3://endpoint/bucket[/prefix]` | S3-compatible object store |
| `kit+ssh` | `kit+ssh://user@host[:port]/path` | SSH with the kit shell |
| `kit+memory` | `kit+memory://` | in-memory (testing only) |
| `kit+closure` | `kit+closure:///abs/dir` | a `kit closure export --branch` directory, read-only (fetch and clone) |

`kit+https` (and loopback-only `kit+http`) speaks
`kit.transport.v1.TransportService` over ConnectRPC &mdash; see
`docs/specs/SPEC-TRANSPORT-CONNECT.md`. Any `/path` on the URL is
accepted (for shape-consistency with the other schemes) but currently
has no wire effect: every RPC resolves to the fixed
`/kit.transport.v1.TransportService/<Method>` path regardless.
Write RPCs against a server that requires the Ed25519 write envelope
need
`kit config transport_auth envelope` &mdash; see the config table above and
SPEC-TRANSPORT-CONNECT §7.3.

The URL path names the repository as `<namespace>/<name>`
(SPEC-TRANSPORT-CONNECT §7.4). Two namespace grammars are accepted: the
self-certifying `ed25519-<64 lowercase hex>` and `0x<40 lowercase hex>`
forms, and the opaque authority-mode form `[a-z0-9][a-z0-9._-]{0,71}`
other than `root`, `ed25519-…` and `0x…`
([SPEC-TRANSPORT-CONNECT §7.4](specs/SPEC-TRANSPORT-CONNECT.md#74-repository-addressing)). An
authority-mode deployment can therefore use a UUIDv7, for example
`kit+https://vcs.example/019c88c3-a904-7bd1-8a5d-3182a0c6978a/repo`. The
URL does not say which mode the server runs; the server still enforces
only its own grammar and answers `invalid_argument` for the other. Plain
`https://` is not a sync remote &mdash; at a server's origin it serves
objects by repository path (SPEC-HTTP-OBJECTS) &mdash; so `kit clone
https://…` is refused with a hint to add the `kit+` prefix.

Private reads on an authority-mode server are decided by the
deployment's authority hook on the signer's key, not by grants or owner
statements. Read one by signing each request: run `kit config
transport_auth envelope` and `kit config trusted_remote_endpoint <url>`,
with a user-scoped `signing_key` as for any private clone. To a caller
the hook does not admit, a private repository answers `not_found`,
indistinguishable from a missing one. `KIT_API_TOKEN` is still sent as
`Authorization: Bearer …`, but the server does not pass it to hooks: it
discards an `Authorization` value unless it is a single admission
credential, and an unsigned request captures no credentials at all.

See `docs/specs/SPEC-TRANSPORT.md` for the other transports' wire
protocols.

## Version output contract

`kit version` prints exactly:

```
kit <X.Y.Z>\n
```

Downstream packagers (Homebrew) assert on this substring. The
format is pinned by a snapshot test in the CLI crate.

## *nix conventions

kit follows common POSIX CLI conventions so shell scripts, pipelines,
and interactive use behave predictably.

### Exit codes

Based on BSD `sysexits(3)`:

| Code | Constant         | Meaning                                      |
| ---- | ---------------- | -------------------------------------------- |
| 0    | `ok`             | Success                                      |
| 1    | `general_error`  | Catch-all for other failures                 |
| 64   | `usage`          | Wrong args or unknown subcommand             |
| 65   | `dataerr`        | Malformed input (corrupt object, bad hash)   |
| 66   | `noinput`        | Missing / unreadable input file              |
| 69   | `unavailable`    | Transport could not connect                  |
| 70   | `software`       | Internal consistency error (a bug, not bad input) |
| 73   | `cantcreat`      | Cannot create output file                    |
| 74   | `ioerr`          | I/O failure, including out of disk space       |
| 75   | `tempfail`       | Temporary failure; retry is safe             |
| 76   | `protocol_error` | Bad URL scheme or malformed server response  |
| 77   | `noperm`         | Permission denied                            |
| 78   | `config_error`   | Unknown config key or invalid value          |

The constants live in `rust/crates/kit-bin/src/exit.rs`. Shell scripts
can distinguish user typos (64) from transient failures (75) without
parsing stderr.

### Environment variables

- **`GIT_EDITOR` / `EDITOR` / `VISUAL`** &mdash; the editor `kit commit`
  opens when neither `-m` nor `-F` is supplied, tried in that order, and
  the editor of `kit tag -a` and `kit rebase -i`. If none is set it falls
  back to `vi`, matching git. An editor that is set always runs, terminal
  or not, so `EDITOR="code --wait"` works from a script. When none is set
  and stdin is not a terminal (CI, an agent), these commands start no `vi`
  and fail at once with a message: pass `-m`/`-F`, or set an editor.
- **`NO_COLOR`** &mdash; if set (any value, including empty) ANSI color on
  stdout is suppressed. See <https://no-color.org>.
- **`CLICOLOR_FORCE=1`** &mdash; force ANSI color even when stdout is piped.
  `NO_COLOR` overrides this.
- **`SSH_AUTH_SOCK`** &mdash; standard OpenSSH agent socket, used by
  `kit+ssh://` transports.
- **`KIT_SSL_CA_FILE`** &mdash; PEM certificate file for additional native
  Connect and S3 HTTPS remote trust. For Connect, it overrides `http.sslCAInfo`
  and adds certificates to the Mozilla roots. For S3, it adds certificates to
  system trust. Both keep chain and hostname verification enabled.
  The self-updater is excluded.
  Missing, unreadable, empty, or malformed files are hard errors. See
  [HTTPS certificate trust](#https-certificate-trust).
- **`XDG_CONFIG_HOME`**, **`XDG_DATA_HOME`**, **`XDG_CACHE_HOME`**,
  **`XDG_STATE_HOME`** &mdash; XDG Base Directory roots for user-level config,
  keystore, cache, and state respectively. Defaults per the freedesktop
  spec (`~/.config`, `~/.local/share`, `~/.cache`, `~/.local/state`).

### File layout

| Path                                | Purpose                                          |
| ----------------------------------- | ------------------------------------------------ |
| `.kit/`                            | Repo-local state (like `.git/`)                  |
| `.kit/config`                      | Repo-local config &mdash; overrides user-level values  |
| `.kit/chunker`                     | Chunker for large files; see `kit config chunker` |
| `.kit/keys/default.key`            | Repo-local Ed25519 signing key                   |
| `.kit/index`                       | Staging index                                    |
| `.kit/index.lock`                  | Held by commit/checkout/merge/rebase             |
| `.kit/COMMIT_EDITMSG`              | Scratch file for `kit commit` without `-m`      |
| `$XDG_CONFIG_HOME/kit/config`      | User-level config (cross-repo defaults)          |
| `$XDG_CONFIG_HOME/kit/grants/`     | Your grant store: `<grant id>.grant` files (0700/0600), never repo-scoped |
| `$XDG_DATA_HOME/kit/keys/`         | User-level keystore (optional)                   |
| `$XDG_CACHE_HOME/kit/`             | User-level cache                                 |
| `$XDG_STATE_HOME/kit/`             | User-level state                                 |

Repo-local values in `.kit/config` win over user-level config except for
security-sensitive signer, keystore, external-signer, and identity selector keys
that kit intentionally accepts only from user scope or explicit flags.

### Signals

- **`SIGINT`** (Ctrl-C) and **`SIGTERM`** usually stop a local command
  at once. `reset --hard` writes the files first, then updates the branch,
  HEAD, and index together. If it stops during the file writes, the files it
  wrote show as local changes. Rerun it with `-f` to finish.
- When `checkout` or `switch` starts restoring files for a branch or detached
  HEAD, the first signal lets it finish updating the worktree, HEAD, and
  index. A second signal stops it immediately. Rerun with `-f` to finish an
  interrupted switch.
- `kit gc` sweeps object temporary files. The next restore that writes into
  a directory removes stale regular restore temporary files there. Status
  and add skip untracked restore temporary files and symlinks. Ref reads
  skip temporary files.
- `push`, `pull`, `fetch`, `clone`, `log`, `reflog`, `grant`, `epoch` and
  `visibility` instead set a graceful-shutdown flag on the first signal.
  They poll it at natural checkpoints and exit with `tempfail` (75) so the
  operation can be retried. `merge`, `rebase`, `cherry-pick`, `revert`,
  `stash`, `bisect`, `worktree`, `remote` and `git pull` let the first
  signal pass, so a multi-step operation is not cut between two writes.
  In all of them a second signal stops the command at once. Wired via
  `signal-hook`'s `flag` module so the CLI stays under its crate-level
  `#![deny(unsafe_code)]`.
- While an editor runs (`kit commit`, `kit tag -a`, `kit rebase -i`), kit
  ignores `SIGINT` and `SIGQUIT`, as git does: the editor gets Ctrl-C, and
  kit waits for it to exit. `SIGTERM` still ends kit.
- **`SIGPIPE`** is ignored. Pipelines like `kit log | head -1` exit
  cleanly without a "Broken pipe" message &mdash; the next write just
  propagates `EPIPE` as a normal I/O error. This is the Rust runtime
  default (since 1.65); kit does not register over it. The behavior
  is pinned by an integration test (`tests/sigpipe.rs`).

### Man page

```sh
# System install (requires root):
sudo cp man/kit.1 /usr/local/share/man/man1/

# User install (preferred if ~/.local/share/man is on MANPATH):
mkdir -p ~/.local/share/man/man1
cp man/kit.1 ~/.local/share/man/man1/

man kit
```

Homebrew users installing from the tap get the man page automatically.

### Shell completions

```sh
# bash (macOS / Homebrew)
cp completions/kit.bash /usr/local/etc/bash_completion.d/

# bash (most Linux)
sudo cp completions/kit.bash /etc/bash_completion.d/

# zsh (anywhere on $fpath; example for Homebrew)
cp completions/kit.zsh /usr/local/share/zsh/site-functions/_kit
```

Then restart your shell (or run `compinit` on zsh). Completion covers
the full subcommand list, common flags, and local branch, remote, and tag names.
Switch, checkout, merge, rebase, branch deletion and renaming, remote removal
and renaming, and tag deletion suggest existing names. Push suggests a remote,
then a local branch. Fetch and pull suggest a remote; those commands accept
no branch argument.
Completion reads local metadata only and stays silent outside a repository.
