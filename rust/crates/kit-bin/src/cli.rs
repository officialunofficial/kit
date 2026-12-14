//! CLI surface constants shared by the main dispatcher and the snapshot
//! tests.
//!
//! `CLI_VERSION` MUST equal `env!("CARGO_PKG_VERSION")` — `build.rs`
//! enforces this at compile time so cosmetic edits to `Cargo.toml` can
//! never desync the Homebrew contract documented in `docs/CLI.md`.
//! `kit version` MUST emit exactly `"kit <X.Y.Z>\n"`.

/// Version string rendered by `kit version`. Pinned to the package
/// version at compile time via `env!`.
pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Full help text for `kit --help` / `kit help` / `kit` (with no
/// args). Pinned by snapshot tests so downstream tooling that greps the
/// binary output sees a stable surface.
pub const HELP_TEXT: &str = "\
usage: kit <command> [args]

commands:
  init [-q] [<dir>]  Create a new kit repository (in <dir>, made if missing)
  add [-A|-u] [-f] [-n] <path>...  Stage files for the next commit
  add .             Stage all files under cwd (respects .gitignore/.kitignore)
  add -A            Stage all changes incl. deletions (no path args)
  add -u            Restage only already-tracked files (no path args)
  add -f <path>     Stage an ignored path (overrides .gitignore/.kitignore)
  add -p <path>...  Interactively choose hunks to stage (y/n/q/a/d per hunk)
  add -n <path>...  Show what would be staged; change nothing
  rm [--cached] [-r] [-f] <path>...  Remove path(s) and stage the deletion
  rm --cached       Stage the removal only; keep the worktree file(s)
  mv [-f] <source>... <dest>  Move/rename tracked path(s) and stage it
                    (into <dest> when it is an existing directory; -f
                    overwrites an existing destination)
  restore [--staged] [--worktree] [--source <rev>] [-f] <path>...
                    Discard worktree changes for path(s) (restore from the
                    index), or --staged to unstage (restore the index entry
                    from HEAD); -f overrides the un-staged-edit guard
  reset [--soft|--mixed|--hard] [-f] [-q] [<commit>]
                    Move HEAD/branch (--soft) or HEAD + reset the index to
                    the commit's tree (--mixed, default); worktree untouched.
                    --hard also resets the worktree (keeps untracked files);
                    refuses to discard dirty/staged content without -f
  hash <file>       Hash a file and store it as a blob
  cat <hash>        Display an object by its hash
  cat-file (-t|-s|-p) <object> | cat-file --batch
                    Show an object's type, size, or content
                    (-p: blob bytes, tree listing, or commit/tag summary;
                    --batch reads object names from stdin, takes no <object>)
  show [--stat] [<object>...] Display objects (default HEAD): a commit/remix
                    with its diff vs the first parent, a tag then its target, a
                    tree listing, or a blob's contents (--stat shows a diffstat
                    instead of the patch for commits/remixes)
  tree              Snapshot working directory as a tree object
  ls-tree [-r] [-z] <tree-ish> [<path>...]
                    List a tree's entries as `<mode> <type> <hash>\t<name>`
                    (-r recurses; -z NUL-terminates with raw paths)
  ls-files [-s] [-z] [--others] [--ignored] [--exclude-standard]
                    List tracked files (-s adds stage info; --others lists
                    untracked; --exclude-standard drops ignored)
  rev-parse [--short[=N]] [--abbrev-ref] [--show-toplevel] [--verify [-q]] [<rev>...]
                    Resolve revisions to object ids (--short abbreviates,
                    --abbrev-ref HEAD prints the branch, --show-toplevel
                    prints the repo root; --verify takes exactly one revision
                    and prints nothing on stdout when it does not resolve,
                    -q also drops the message; kit always errors on a bad
                    revision)
  merge-base [--is-ancestor] <a> <b>  Print the common ancestor of two
                    commits (--is-ancestor tests ancestry: exit 0/1, no output)
  rev-list [--count] [-n N] <rev> | <A>..<B> | <A>...<B>
                    List commit ids reachable from <rev>, or in a range
                    (--count prints the number; -n/--max-count stops after N)
  show-ref [--heads] [--tags] [<pattern>...]
                    List refs as `<hash> <refname>` (a <pattern> keeps the refs
                    it names: the full name or its trailing components)
  for-each-ref [--format=<fmt>] [<pattern>...]
                    Iterate refs, optionally with a %(atom) format string
  symbolic-ref [--short] <name> [<ref>]
                    Read a symbolic ref, or (with <ref>) repoint it
                    (e.g. symbolic-ref HEAD refs/heads/main)
  update-ref [-d] <ref> [<newvalue> [<oldvalue>]]
                    Create/update/delete refs/heads/* or refs/tags/*
                    (<oldvalue> compare-and-swap; all-zero = must be absent,
                    update mode only; -d's <oldvalue> must be concrete)
  ref list [--pattern <glob>]  List every ref's full name + resolved hash
                    (`<refname> <hash>`, sorted; covers refs/heads/*,
                    refs/tags/*, refs/remotes/*/*; --pattern is a shell glob
                    on the full name, `*` spans `/`)
  ref cat <name>    Print the resolved hash for one ref (HEAD,
                    refs/heads/<b>, refs/tags/<t>, or refs/remotes/<r>/<b>),
                    following HEAD's symbolic indirection
  commit [-a] [-q] [--amend] [--allow-empty] [-m <msg> | -F <file>] [--author <spec>] [--format=json]
                    Create a signed commit (opens $EDITOR if -m/-F omitted).
                    -F reads the message from <file> (`-` = stdin); --author
                    overrides the commit author. After `merge --no-commit`
                    (or a resolved merge) this records a two-parent merge commit.
                    -q suppresses the summary; kit always signs;
                    --allow-empty also lets the first commit have nothing
                    staged; --format=json emits a JSON result object on success
  commit --amend [-m <msg>]  Replace HEAD: re-commit on HEAD's parent, re-sign,
                    move the branch. Reuses HEAD's message if -m omitted.
                    The superseded commit becomes unreachable; `gc` can reclaim it.
  log [--oneline] [--abbrev-commit] [--abbrev[=N]] [--format=json] [--author PAT]... [--grep PAT]... [-F] [-i] [--all-match] [--invert-grep] [--since DATE] [--until DATE] [--no-merges] [--first-parent] [-p|--patch] [--stat] [--all] [--decorate] [--graph] [-n N] [<rev> | <A>..<B> | <A>...<B>]
                    Show commit history (default prints the full message
                    body + a UTC date; --oneline/--abbrev-commit abbreviate
                    the commit id, --abbrev[=N] sets the length (default 7);
                    --format=json emits JSONL with the raw timestamp).
                    --author/
                    --grep filter by regex on the author identity / commit
                    message (-F literal, -i ignore case, --all-match needs
                    every --grep, --invert-grep keeps non-matches); --since/--until bound the commit
                    timestamp (@<unix>, now/today/yesterday, N-unit-ago,
                    or YYYY-MM-DD[ HH:MM:SS]); --no-merges hides
                    merge commits from the output; --first-parent walks
                    only first parents, never entering a merged side
                    branch. Filters apply before -n's limit. Optional
                    <rev> starts the walk there; <A>..<B> shows commits in B
                    not in A; <A>...<B> the symmetric difference (empty
                    side = HEAD). -p/--patch and --stat follow each commit
                    with its diff against the first parent; --all starts at
                    HEAD, every branch, remote-tracking ref and tag;
                    --decorate names the refs at each commit; --graph draws
                    the commit graph in the margin
  reflog [<ref>] [--format=json] [-n N]
                    Show a branch's first-parent ancestry (read-only).
                    Lists the branch's first-parent chain (newest first,
                    addressed <ref>@{N}); defaults to HEAD's branch. With
                    --features history-mmr, cross-checks each entry against
                    the canonical ancestry snapshot. Not a full Git reflog:
                    @{N} indexes the reachable chain, so superseded commits
                    (after amend/reset) are not listed.
  status [--porcelain[=v1|v2]] [-s|--short] [-z]
                    Show staged and working tree changes (--porcelain, or
                    its -s/--short alias, emits machine-readable XY lines;
                    --porcelain=v2 emits git's richer per-path format with
                    modes + object ids; special-byte paths are C-style
                    quoted; -z NUL-terminates records with raw paths)
  diff [--staged|--cached] [--name-only|--name-status|--stat] [--merge-base] [--exit-code|--quiet] [--color[=WHEN]|--no-color] [-w|-b] [-U N] [-z] [<rev> [<rev>] | <a>..<b> | <a>...<b>] [<path>...]
                    Show changes as a unified patch (HEAD vs workdir,
                    --staged for HEAD vs index, a single revision vs the
                    worktree, two revisions, an A..B range, or an A...B
                    symmetric range = merge-base(a,b) vs b; --merge-base
                    diffs the merge base of the given revisions (the flag
                    spelling of A...B); revisions
                    are refs, commits, or short hashes). --name-only lists
                    changed paths; --name-status prefixes each with an
                    A/D/M (T = mode change) letter; --stat shows per-file
                    change counts + a +/- graph and a summary line; -z
                    NUL-terminates name-only/-status records with raw paths
                    (else special-byte paths are C-style quoted); -w/
                    --ignore-all-space and -b/--ignore-space-change control
                    whitespace sensitivity (-w wins if both given); -U<n>/
                    --unified=<n> sets the context-line count (default 3)
  branch [-v|--verbose] [--format=json]
                    List branches (* marks current; no commit id by
                    default, like git; -v adds the abbreviated id +
                    subject; JSONL with --format=json)
  branch <name>     Create a branch at HEAD
  branch -d <name>  Delete a branch (safe; refuses the current branch)
  branch -D <name>  Force-delete a branch (errors on an absent branch,
                    like git; still refuses the current branch)
  branch -m [<old>] <new>  Rename a branch (current branch if <old> omitted)
  branch -u <upstream> [<branch>]  Track a remote branch: <upstream> is an
                    existing <remote>/<branch> (--set-upstream-to=<upstream>)
  branch --unset-upstream [<branch>]  Stop tracking (the repo config only)
  branch --show-current  Print the current branch name
  branch [--list] [--contains [<c>]] [--no-contains [<c>]] [--merged [<c>]] [--no-merged [<c>]] [<pattern>...]
                    Filter the listing (like git): <pattern> are shell globs on
                    branch names (enabled by --list or any filter; `*`/`?`/`[…]`,
                    `*` spans `/`); --contains keeps branches whose tip has <c>
                    as an ancestor; --merged keeps those merged into <c>; the
                    --no-* forms invert. All four commit args default to HEAD
                    when omitted
  checkout [-f] <branch>  Switch HEAD to a branch and restore files (-f
                    discards local changes that would block the switch)
  checkout -b|-B <new> [<start>]  Create (or -B reset) a branch and switch to it
  switch <branch>   Switch branches (git switch)
  switch -c|-C <new> [<start>]    Create (or -C reset) a branch and switch to it
  clean [-n] [-f] [-d] [-x|-X] [<path>...]
                    Remove untracked files (refuses without -f; -n
                    previews). -d also removes untracked dirs; -x includes
                    ignored files, -X removes only ignored
  tag [<name>] [<commit>] [--format=json]  List tags, or create a lightweight tag
  tag -l [<pattern>]  List tags, optionally filtered by a shell glob
                    (JSONL with --format=json)
  tag -a <name> [-m <msg>] [--author <spec>] [<commit>]  Create an annotated tag
  tag -s <name> [-m <msg>] [--author <spec>] [<commit>]  Create a signed tag
  tag -d <name>     Delete a tag
  config [--format=json]  Show all configuration values (JSON with --format=json)
  config <key> [--format=json]  Show one value
  config <key> <value>  Set a configuration value
  config --unset <key>  Remove a configuration value (idempotent; unknown key errors)
  config --get-regexp <regex>  Print `key value` for each set key whose name matches
  config alias.<name> <args>  Define a user-scoped alias: `kit <name>` runs `kit <args>`
  config [--local|--global] <key> <value>|--unset <key>  Force repo/user scope
  config user.identity <value>  Set author Identity
                        (ed25519:<hex>, mid:<N>, or raw [kind][len][bytes] hex)
  config trusted_remote_endpoint <url>  Trust an HTTP/S3 remote for ambient env credentials
  config ssh.strict_host_key_checking <yes|no|accept-new>  Override SSH host policy
  config ssh.user_known_hosts_file <path>  Custom SSH known_hosts file
  config ssh.identity_file <path>  SSH private key file
  merge [--no-commit] [-m <msg>] [--format=json] <branch> | --continue | --abort
                    Merge a branch into HEAD (--no-commit stages the merge and
                    stops before committing; finish with `kit commit` or
                    `kit merge --continue`; -m overrides the merge message;
                    --format=json emits a JSON outcome object)
  push [<remote> [<src>:<dst>|<branch>]] [-u|--set-upstream] [--all] [-f|--force|--force-with-lease] [--delete <remote> <ref>] [--dry-run] [--format=json]
                    Push current branch to its upstream (--all mirrors every
                    branch; -u records the upstream; prints git's `To <url>` +
                    ref-update summary, or `Everything up-to-date`;
                    <src>:<dst> pushes the local branch <src> to the remote
                    branch <dst>, a lone <branch> means <branch>:<branch>,
                    and the branch need not be the current one; wildcards,
                    a leading `+`, a delete and non-branch refs are errors;
                    --format=json emits a JSON outcome object)
  pull [<remote>] [--all] [--rebase|--no-ff] [--tags|--no-tags] [--format=json]  Pull changes from remote (fast-forward;
                    prints `Updating <a>..<b>`/`Fast-forward`/diffstat, or
                    `Already up to date.`); --all pulls every configured remote;
                    --rebase replays the current branch onto the fetched one;
                    --no-ff always writes a merge commit;
                    --format=json emits a JSON outcome object
  fetch [<remote>] [--all] [--depth N|--deepen N|--unshallow] [-p|--prune] [--tags|--no-tags] [--format=json]  Download from remote without merging
                    (prints `From <url>` + per-ref summary; silent when nothing
                    changed); --all fetches every configured remote; --prune
                    deletes the remote-tracking refs of branches the remote
                    lost; every remote tag is fetched unless --no-tags, and a
                    refused tag prints `! [rejected]` and exits 1;
                    --format=json emits a JSON outcome object
  worktree add <path> [<commit-ish>]  Create a linked working tree (shares the
                    object store and refs; own HEAD/index/stash). With no
                    commit-ish, creates a branch named after the path
  worktree list [--porcelain]  List the main and every linked working tree
  worktree remove [--force] <path>     Remove a linked working tree
  worktree prune [--dry-run]   Delete registry entries whose tree is gone
  worktree move [-f] <path> <new-path>  Move a linked working tree
  worktree lock [--reason <text>] <path>  Lock a tree against remove/prune/move
  worktree unlock <path>  Unlock a linked working tree
  worktree repair [<path>...]  Repair the links between trees and the registry
  stash [--format=json]  Stash working dir changes (save WIP; -m for a message;
                    --format=json emits a JSON outcome, or JSONL on `list`)
  stash save|push -m <msg>  Stash with a message
  stash push -a|--all  Also stash ignored files, such as build output
  stash list        List stash entries (printed as stash@{N})
  stash pop [--index] [<n>|stash@{n}]    Apply and remove a stash entry (default
                    0; --index also restores the staged state, like git)
  stash apply [--index] [<n>|stash@{n}]  Apply a stash entry, keeping it (default
                    0; --index also restores the staged state)
  stash drop [<n>|stash@{n}]   Remove a stash entry without applying
  stash clear       Remove all stash entries
  stash show [<n>|stash@{n}]   Show the diff of a stash entry (default 0)
  stash branch <name> [<n>|stash@{n}]  Branch from the stash's base commit and
                    pop the entry there, staged state included
  clone [--depth N] [--sparse ...] [-b <branch>] [-o <name>] [--tags|--no-tags] <url>  Clone a repository
                    (-b checks out <branch> instead of the remote default;
                    -o names the cloned remote <name> instead of `default`)
  remote [-v|--verbose] [--format=json]  List remotes (names only; -v adds
                    `<name>\t<url> (fetch)`/`(push)`; JSON with --format=json)
  remote add [<name>] <url>  Add a remote (kit+file://, kit+https://, kit+s3://, kit+ssh://, kit+closure://)
  remote set [<name>] <url>  Alias for 'remote add'
  remote remove <name>  Remove a named remote (`default` clears the flat remote)
  remote rename <old> <new>  Rename a named remote
  remote get-url <name>  Print a remote's URL
  remote set-url <name> <url>  Change a remote's URL
  key generate|list|import|export|delete  Manage user-scoped keystore keys
  grant create|add|list|revoke  Issue, import, list and revoke write and read grants
                    (create --cap read|read,write|write --grantee <hex> --repo <name>|--all
                    [--refs <pattern=cufd>] [--audience <origin>] [--ttl 7d] [--store];
                    a push that moves an existing branch needs the f flag while servers
                    are opaque: issue such grants as cuf;
                    add [--remote <remote>|--offline] <file|->; list [--check] [--json];
                    revoke <remote> [--prune])
  epoch show|bump <remote>  Show or advance a namespace's grant epoch on a remote
                    (bump [--by <n>] revokes grants issued at a lower epoch)
  visibility set <remote> public|private [--statement]
                    Switch a repository between public and private
  keygen [--algorithm ed25519|secp256k1|p256] [--force] [--print-pubkey]
                    Generate a new signing key (defaults to Ed25519)
  cherry-pick [-n] [-m <parent-number>] [--format=json] <hash> | --continue | --abort
                    Apply a commit to the current branch (-n stages the change
                    without committing; -m/--mainline selects the mainline
                    parent when replaying a merge commit, like git;
                    --format=json emits a JSON outcome object)
  revert [-n] [-m <parent-number>] [--format=json] <commit> | --continue | --abort
                    Create a new commit undoing <commit> (forward commit;
                    conflict-aware; -n stages the revert without committing;
                    -m picks the mainline parent (1-based) to revert a merge;
                    --format=json emits a JSON outcome object)
  rebase <branch>    Replay commits onto a different base
  rebase --onto <newbase> <upstream> [<branch>]  Replay <upstream>..<branch>
                     onto <newbase>
  rebase -i <branch> Interactive: reorder/drop/reword/squash/fixup the todo
  rebase --continue  Continue rebase after conflict resolution
  rebase --skip      Drop the current commit and continue
  rebase --abort     Abort rebase and restore original state
                    (--format=json on any form emits a JSON outcome object)
  bisect start       Begin binary search for a bug
  bisect good [hash] Mark a commit as good
  bisect bad [hash]  Mark a commit as bad
  bisect run <cmd>...  Auto-bisect: run <cmd> per candidate, classify by
                     exit status (0=good/125=skip/1-127=bad), print first bad
  bisect reset       End bisect and restore original state
  rerere [status | diff | forget <path> | clear | gc]
                    Inspect and maintain recorded conflict resolutions
                    (on with `rerere.enabled`)
  gc [-n] [--grace-secs SECS]
                    Reclaim unreachable objects older than the grace
                    window (default 14d); -n/--dry-run previews
  sparse-checkout    Manage sparse checkout patterns
  serve <path>       Start SSH transport server (internal)
  mcp [--repository <path>]
                    Start a Model Context Protocol server on stdio so MCP
                    clients can drive this repository (status/diff/log/add/
                    commit/branch + verify/attest); --repository confines
                    tool calls to that path
  git export <dest>  Export refs to a git mirror, one-way; --passthrough
                    publishes an imported repo as a true git fork
  git import <url> [<dir>]  Import a git upstream as a signed downstream fork
  git fetch|pull     Update refs/remotes/<name>/* and imported tags from the
                    upstream (locally-moved tags are never clobbered);
                    pull also fast-forwards the current branch
  git verify         Verify bridge state against the local store
                    (--fork-audit re-derives referenced content)
  git status         Show bridge state dirs: direction, endpoints, key, refs
  git format-patch <range>  Render native commits as `git am`-able patches
  apply [--index | --cached] [-R] [--check | --stat] <patch>...
                    Apply patches to the worktree, the index or both; all
                    or nothing, never with fuzz
  am <mbox>... | --continue | --skip | --abort
                    Apply a mailbox of patch mails as signed commits
  archive [--format=tar|tar.gz] [--prefix=<dir>/] [-o <file>] <tree-ish> [<path>...]
                    Write the tree of a revision as a tar archive, the
                    same bytes on every machine
  shortlog [-s] [-n] [-e] [--format=json] [<rev> | <range>] [[--] <path>...]
                    Group commits by author, for release notes
  range-diff [--creation-factor=<n>] <old-base>..<old-tip> <new-base>..<new-tip>
                    Show how each commit of a series changed between two
                    versions of it; also <old>...<new> and <base> <old> <new>
  describe [--tags] [--always] [--abbrev=<n>] [--long] [--dirty[=<mark>]] [--match <glob>] [--exclude <glob>] [<rev>]
                    Name a commit after the nearest tag: <tag>-<n>-k<id>
  grep [-i] [-w] [-v] [-n] [-l] [-c] [-q] [-F|-E|-G] [-e <pattern>]... [<pattern>] [--cached | <rev>...] [[--] <path>...]
                    Print lines of tracked files that match a pattern;
                    exit 0 on a match, 1 on none
  blame [--format=json|--porcelain|--line-porcelain] [-w] [-M[<num>]] [-C[<num>]] [--ignore-rev <rev>] [--ignore-rev-precise] [--first-parent] [--reverse] [-L <start>,<end>] [<rev>] <file>
                    Show line-level commit attribution; -L limits to a line
                    range, -w ignores whitespace, -M/-C detect moved/copied
                    lines (inline -M<num>/-C<num> sets the threshold),
                    --ignore-rev/--ignore-revs-file skip noise commits,
                    --ignore-rev-precise refines that fall-through by content
                    (kit-only), --first-parent limits the merge-aware walk to
                    first parents, --reverse <start>..<end> walks history
                    forward, <rev> blames as of a revision (default HEAD; JSONL
                    with --format=json, or git-shaped
                    --porcelain/--line-porcelain)
  prove <rev> [<path>] [--chunk N | --range OFFSET:LEN] [-o FILE] [--format=json]
                    Build a disclosure bundle proving a path, chunk, or
                    byte range belongs to a commit (or remix)
  verify <rev> [--full] [--trusted] [--trust-roots <path>]
                    Verify the signature on a commit, remix, or signed tag.
                    --trusted or --trust-roots requires a listed signer for
                    the named object. --full checks ancestor signatures
                    and requires complete history.
  verify-proof <commit-id> <bundle|-> [--expect-path PATH] [--trusted] [--trust-roots PATH] [--format=json] [--payload-out FILE]
                    Verify a disclosure bundle against a trusted 64-hex
                    commit id (does not resolve refs)
  closure export <rev> [--history] [--branch <name>] [--since <rev>] [-o DIR] [--force] [--format=json]
                    Export a commit's object-set closure as MANIFEST.mkcl
                    plus raw-only packs (not `kit git export`)
  closure verify <commit-id> [--from DIR] [--history] [--show-unreferenced] [--format=json]
                    Verify a closure directory against a trusted id, or
                    check the local store (revision allowed without --from);
                    local mode streams reachable objects by default;
                    --show-unreferenced enumerates every local object and
                    reveals the unreferenced list
  closure repair-indexes
                    Rebuild damaged local pack indexes from verified packs
  attest [--commit <hash>] [--algorithm <alg>] [--signer <kind>] [--predicate-type <URI>] [--predicate-file <path>]
         [--additional-signer \"algorithm=<alg>,signer=<kind>[,path=<p>]\"]... [--external-signer-arg <V>]...
                    Produce a signed DSSE attestation for a commit
                    (--external-signer-arg is repeatable; the supplied list
                    replaces attest.external_signer_args from config)
  verify-attest [--commit <hash>] [--trust-roots <path>] [--algorithm <filter>] [--predicate-type <URI>] [--format=json]
                    Report all attestations. One matching envelope with
                    a trusted signature suffices.
  trust add <keyid> <pubkey-hex> [--kind <kind>] [--trust-roots <path>] [--force]
  trust list [--trust-roots <path>] [--json]
  trust remove <keyid> [--trust-roots <path>] --yes
                    Manage the trust-roots registry `verify --trusted` and
                    `verify-attest` read from
  self update [--version <tag>] [--check] [--allow-downgrade] [--format human|json]
                    Update this binary in place from a GitHub Release.
                    Use OS certificate trust and check the release
                    checksum when present; ignore custom remote CAs.
                    Only for installer-managed binaries (curl kit.storage |
                    sh); refuses with guidance under brew/cargo.
                    --check only reports; `latest` never downgrades
  help              List commands and global flags.
  version           Print version. Also available as the top-level
                    `--version` / `-V` flags; all emit `kit <X.Y.Z>`.

global flags (before <command>):
  -C <path>         Run as if started in <path> (repeatable, like git)
  -c <key>=<value>  One-shot config override for this invocation
                    (security-sensitive keys refused)
";

#[cfg(test)]
mod tests {
    use super::*;

    /// True iff `needle` occurs in `haystack` as a whole token: the
    /// characters immediately before and after the match (if any) are
    /// not alphanumeric/hyphen. Plain `.contains()` would let a short
    /// command name like `"rm"` match inside an unrelated word (e.g.
    /// "perform"), so this pins word-boundary coverage instead.
    fn contains_word(haystack: &str, needle: &str) -> bool {
        fn is_word_char(c: char) -> bool {
            c.is_ascii_alphanumeric() || c == '-'
        }
        haystack.match_indices(needle).any(|(idx, m)| {
            let before_ok = haystack[..idx]
                .chars()
                .next_back()
                .is_none_or(|c| !is_word_char(c));
            let after_ok = haystack[idx + m.len()..]
                .chars()
                .next()
                .is_none_or(|c| !is_word_char(c));
            before_ok && after_ok
        })
    }

    #[test]
    fn help_contains_every_documented_subcommand() {
        // Every top-level subcommand enumerated in docs/CLI.md — this
        // doubles as a reminder to refresh HELP_TEXT whenever CLI.md
        // grows a new command.
        let required = [
            "init",
            "add",
            "rm",
            "mv",
            "restore",
            "reset",
            "hash",
            "cat",
            "cat-file",
            "tree",
            "ls-tree",
            "ls-files",
            "rev-parse",
            "show",
            "show-ref",
            "for-each-ref",
            "symbolic-ref",
            "update-ref",
            "ref",
            "commit",
            "log",
            "reflog",
            "status",
            "diff",
            "branch",
            "checkout",
            "clean",
            "tag",
            "config",
            "merge",
            "push",
            "pull",
            "fetch",
            "stash",
            "clone",
            "remote",
            "key",
            "keygen",
            "cherry-pick",
            "rebase",
            "bisect",
            "rerere",
            "grep",
            "shortlog",
            "range-diff",
            "describe",
            "apply",
            "am",
            "archive",
            "sparse-checkout",
            "self",
            "serve",
            "mcp",
            "blame",
            "prove",
            "verify",
            "verify-proof",
            "closure",
            "trust",
            "version",
            "worktree",
        ];
        for cmd in required {
            assert!(
                contains_word(HELP_TEXT, cmd),
                "HELP_TEXT missing documented subcommand: {cmd}"
            );
        }
    }
}
