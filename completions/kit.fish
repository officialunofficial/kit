# kit(1) fish completion
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Install:
#   cp kit.fish ~/.config/fish/completions/
# or copy to a system completions dir on your distribution.
#
# Argument names come from the private, local-only kit __complete helper.

# Disable file completion at the top level; we'll only complete known
# subcommands until the user provides one.
complete -c kit -f

set -l __kit_subcommands \
    init add rm mv restore reset hash cat cat-file show tree ls-tree ls-files rev-parse rev-list merge-base show-ref for-each-ref symbolic-ref update-ref ref commit log reflog status diff branch checkout switch clean \
    tag config merge push pull fetch stash worktree clone remote key grant epoch visibility keygen \
    cherry-pick revert rebase bisect rerere gc grep shortlog range-diff archive describe apply am sparse-checkout serve mcp git blame prove verify \
    verify-proof closure attest verify-attest trust self version help

# Subcommand list (only when no subcommand has been entered yet).
complete -c kit -n "not __fish_seen_subcommand_from $__kit_subcommands" \
    -a "$__kit_subcommands"

# Top-level flags. --version/-V are aliases of the `version` subcommand.
complete -c kit -n "not __fish_seen_subcommand_from $__kit_subcommands" \
    -l help -s h -d "Show help"
complete -c kit -n "not __fish_seen_subcommand_from $__kit_subcommands" \
    -l version -s V -d "Print version"

# Per-subcommand flags (kept minimal, mirrors kit.bash).
complete -c kit -n "__fish_seen_subcommand_from add; and not __fish_seen_subcommand_from trust remote worktree" \
    -l all -s A -d "Stage all changes incl. deletions"
complete -c kit -n "__fish_seen_subcommand_from add; and not __fish_seen_subcommand_from trust remote worktree" \
    -l update -s u -d "Restage only tracked files"
complete -c kit -n "__fish_seen_subcommand_from add; and not __fish_seen_subcommand_from trust remote worktree" \
    -l force -s f -d "Stage an ignored path"
complete -c kit -n "__fish_seen_subcommand_from add; and not __fish_seen_subcommand_from trust remote worktree" \
    -l dry-run -s n -d "Show what would be staged"
complete -c kit -n "__fish_seen_subcommand_from add; and not __fish_seen_subcommand_from trust remote worktree" \
    -l patch -s p -d "Interactively choose hunks to stage"
complete -c kit -n "__fish_seen_subcommand_from rm" \
    -l cached -d "Stage removal only; keep worktree file"
complete -c kit -n "__fish_seen_subcommand_from rm" \
    -l recursive -s r -d "Remove a directory recursively"
complete -c kit -n "__fish_seen_subcommand_from rm" \
    -l force -s f -d "Remove even if locally modified"
complete -c kit -n "__fish_seen_subcommand_from mv" \
    -l force -s f -d "Overwrite an existing destination"
complete -c kit -n "__fish_seen_subcommand_from restore" \
    -l staged -s S -d "Unstage: restore index entry from HEAD"
complete -c kit -n "__fish_seen_subcommand_from restore" \
    -l worktree -s W -d "Restore the worktree file"
complete -c kit -n "__fish_seen_subcommand_from restore" \
    -l source -d "Restore content from this revision" -r
complete -c kit -n "__fish_seen_subcommand_from restore" \
    -l force -s f -d "Overwrite locally-modified files"
complete -c kit -n "__fish_seen_subcommand_from reset" \
    -l soft -d "Move HEAD only; keep index and worktree"
complete -c kit -n "__fish_seen_subcommand_from reset" \
    -l mixed -d "Move HEAD and reset the index (default)"
complete -c kit -n "__fish_seen_subcommand_from reset" \
    -l hard -d "Also reset the worktree (keeps untracked)"
complete -c kit -n "__fish_seen_subcommand_from reset" \
    -s f -l force -d "With --hard, discard dirty/staged content"
complete -c kit -n "__fish_seen_subcommand_from clean" \
    -s n -l dry-run -d "Preview without deleting"
complete -c kit -n "__fish_seen_subcommand_from clean" \
    -s f -l force -d "Actually delete (required)"
complete -c kit -n "__fish_seen_subcommand_from clean" \
    -s d -d "Also remove untracked directories"
complete -c kit -n "__fish_seen_subcommand_from clean" \
    -s x -d "Also remove ignored files"
complete -c kit -n "__fish_seen_subcommand_from clean" \
    -s X -d "Remove only ignored files"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -l staged -d "Diff HEAD vs the staged index"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -l cached -d "Alias for --staged"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -l name-only -d "List changed paths only"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -l name-status -d "List status letter + path"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -l stat -d "Diffstat: counts + graph + summary"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -l merge-base -d "Diff against the merge base of the revisions"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -s w -l ignore-all-space -d "Ignore whitespace when comparing lines"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -s b -l ignore-space-change -d "Ignore changes in the amount of whitespace"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -s U -l unified -d "Context lines around each hunk (default 3)"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -s z -d "NUL-terminate name-only/name-status records, raw paths"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -s M -l find-renames -d "Detect renames at a similarity threshold (default 50%)"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -l no-renames -d "Turn off rename detection"
complete -c kit -n "__fish_seen_subcommand_from diff" \
    -s l -d "Rename candidate limit (default 1000, 0 for none)"
complete -c kit -n "__fish_seen_subcommand_from cat-file" \
    -s t -d "Print object type"
complete -c kit -n "__fish_seen_subcommand_from cat-file" \
    -s s -d "Print object size"
complete -c kit -n "__fish_seen_subcommand_from cat-file" \
    -s p -d "Pretty-print object content"
complete -c kit -n "__fish_seen_subcommand_from cat-file" \
    -l batch -d "Read object names from stdin"
complete -c kit -n "__fish_seen_subcommand_from ls-tree" \
    -s r -d "Recurse into sub-trees"
complete -c kit -n "__fish_seen_subcommand_from ls-tree" \
    -s z -d "NUL-terminate records, raw paths"
complete -c kit -n "__fish_seen_subcommand_from ls-files" \
    -s s -l stage -d "Show stage info"
complete -c kit -n "__fish_seen_subcommand_from ls-files" \
    -s z -d "NUL-terminate records, raw paths"
complete -c kit -n "__fish_seen_subcommand_from ls-files" \
    -l others -d "List untracked worktree files"
complete -c kit -n "__fish_seen_subcommand_from ls-files" \
    -l ignored -d "Show only ignored files"
complete -c kit -n "__fish_seen_subcommand_from ls-files" \
    -l exclude-standard -d "Drop .kitignore-ignored files"
complete -c kit -n "__fish_seen_subcommand_from rev-parse" \
    -l verify -d "Require one revision that resolves"
complete -c kit -n "__fish_seen_subcommand_from rev-parse" \
    -l quiet -s q -d "With --verify, print no message"
complete -c kit -n "__fish_seen_subcommand_from rev-parse" \
    -l short -d "Abbreviate the id (default 7)"
complete -c kit -n "__fish_seen_subcommand_from rev-parse" \
    -l abbrev-ref -d "Print the short symbolic name"
complete -c kit -n "__fish_seen_subcommand_from rev-parse" \
    -l show-toplevel -d "Print the repository root"
complete -c kit -n "__fish_seen_subcommand_from rev-parse" \
    -l is-shallow-repository -d "Print whether the repository is shallow"
complete -c kit -n "__fish_seen_subcommand_from show-ref" \
    -l heads -d "Only refs/heads"
complete -c kit -n "__fish_seen_subcommand_from show-ref" \
    -l tags -d "Only refs/tags"
complete -c kit -n "__fish_seen_subcommand_from for-each-ref" \
    -l format -d "Output format with %(atom) tokens"
complete -c kit -n "__fish_seen_subcommand_from symbolic-ref" \
    -l short -d "Print the short ref name"
complete -c kit -n "__fish_seen_subcommand_from update-ref" \
    -l delete -s d -d "Delete the ref"
complete -c kit -n "__fish_seen_subcommand_from ref; and not __fish_seen_subcommand_from list cat" -a "list cat"
complete -c kit -n "__fish_seen_subcommand_from ref; and __fish_seen_subcommand_from list" \
    -l pattern -d "Shell-glob filter on the full ref name"
complete -c kit -n "__fish_seen_subcommand_from status" \
    -l porcelain -d "Machine-readable XY output" -xa "v1 v2"
complete -c kit -n "__fish_seen_subcommand_from status" \
    -s s -l short -d "Short format; alias for --porcelain=v1"
complete -c kit -n "__fish_seen_subcommand_from status" \
    -s z -d "NUL-terminate records; raw unquoted paths"
complete -c kit -n "__fish_seen_subcommand_from status" \
    -l find-renames -d "Detect renames at a similarity threshold (default 50%)"
complete -c kit -n "__fish_seen_subcommand_from status" \
    -l no-renames -d "Turn off rename detection"
complete -c kit -n "__fish_seen_subcommand_from commit" \
    -l all -s a -d "Stage tracked changes"
complete -c kit -n "__fish_seen_subcommand_from commit" \
    -l amend -d "Replace HEAD instead of adding a new commit"
complete -c kit -n "__fish_seen_subcommand_from commit" \
    -l fixup -d "Make a fixup! commit for rebase --autosquash" -r
complete -c kit -n "__fish_seen_subcommand_from commit" \
    -l squash -d "Make a squash! commit for rebase --autosquash" -r
complete -c kit -n "__fish_seen_subcommand_from commit" \
    -l message -s m -d "Commit message" -r
complete -c kit -n "__fish_seen_subcommand_from commit" \
    -l file -s F -d "Read the commit message from a file (- for stdin)" -r
complete -c kit -n "__fish_seen_subcommand_from commit" \
    -l author -d "Override the author identity" -r
complete -c kit -n "__fish_seen_subcommand_from shortlog" -s s -l summary -d "Print counts only"
complete -c kit -n "__fish_seen_subcommand_from shortlog" -s n -l numbered -d "Sort by count"
complete -c kit -n "__fish_seen_subcommand_from shortlog" -s e -l email -d "Keep the email or key id"
complete -c kit -n "__fish_seen_subcommand_from shortlog" -l format -d "Output format" -xa "default json"
complete -c kit -n "__fish_seen_subcommand_from archive" -l format -d "Archive format" -xa "tar tar.gz"
complete -c kit -n "__fish_seen_subcommand_from archive" -l prefix -d "Text before every path" -x
complete -c kit -n "__fish_seen_subcommand_from archive" -s o -l output -d "Write to this file" -r
complete -c kit -n "__fish_seen_subcommand_from range-diff" -l creation-factor -d "Cost of an unpaired commit, in percent" -x
complete -c kit -n "__fish_seen_subcommand_from range-diff" -l no-dual-color -d "Accepted for git; kit prints no color"
complete -c kit -n "__fish_seen_subcommand_from apply" -l index -d "Apply to the worktree and the index"
complete -c kit -n "__fish_seen_subcommand_from apply" -l cached -d "Apply to the index only"
complete -c kit -n "__fish_seen_subcommand_from apply" -s R -l reverse -d "Apply in reverse"
complete -c kit -n "__fish_seen_subcommand_from apply" -l check -d "Check only; write nothing"
complete -c kit -n "__fish_seen_subcommand_from apply" -l stat -d "Print a diffstat; write nothing"
complete -c kit -n "__fish_seen_subcommand_from am" -l continue -d "Commit the staged result and go on"
complete -c kit -n "__fish_seen_subcommand_from am" -l skip -d "Drop the stopped mail"
complete -c kit -n "__fish_seen_subcommand_from am" -l abort -d "Return to where am started"
complete -c kit -n "__fish_seen_subcommand_from describe" -l tags -d "Count lightweight tags"
complete -c kit -n "__fish_seen_subcommand_from describe" -l always -d "Fall back to the short id"
complete -c kit -n "__fish_seen_subcommand_from describe" -l abbrev -d "Id length" -r
complete -c kit -n "__fish_seen_subcommand_from describe" -l long -d "Always print the long form"
complete -c kit -n "__fish_seen_subcommand_from describe" -l dirty -d "Mark a changed worktree"
complete -c kit -n "__fish_seen_subcommand_from describe" -l match -d "Keep tags matching a glob" -r
complete -c kit -n "__fish_seen_subcommand_from describe" -l exclude -d "Drop tags matching a glob" -r
complete -c kit -n "__fish_seen_subcommand_from grep" -s i -l ignore-case -d "Ignore case"
complete -c kit -n "__fish_seen_subcommand_from grep" -s w -l word-regexp -d "Match whole words"
complete -c kit -n "__fish_seen_subcommand_from grep" -s v -l invert-match -d "Select lines that do not match"
complete -c kit -n "__fish_seen_subcommand_from grep" -s n -l line-number -d "Print line numbers"
complete -c kit -n "__fish_seen_subcommand_from grep" -s l -l files-with-matches -d "Print only paths"
complete -c kit -n "__fish_seen_subcommand_from grep" -s c -l count -d "Print counts"
complete -c kit -n "__fish_seen_subcommand_from grep" -s q -l quiet -d "Print nothing"
complete -c kit -n "__fish_seen_subcommand_from grep" -s F -l fixed-strings -d "Literal patterns"
complete -c kit -n "__fish_seen_subcommand_from grep" -s e -d "A pattern" -r
complete -c kit -n "__fish_seen_subcommand_from grep" -l cached -d "Search the staged content"
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -l format -d "Output format (default|json)" -r -a "default json"
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -s L -l lines -d "Restrict output to a line range" -r
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -s w -l ignore-whitespace -d "Ignore whitespace when matching lines"
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -s M -l find-moves -d "Detect lines moved within the file"
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -s C -l find-copies -d "Detect lines copied from other files (repeatable)"
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -l ignore-rev -d "Skip a noise commit during attribution" -r
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -l ignore-revs-file -d "Skip commits listed in a file" -r -F
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -l ignore-rev-precise -d "Content-addressed ignore-rev fall-through (requires --ignore-rev)"
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -l first-parent -d "Follow only first parents (disable merge-aware blame)"
complete -c kit -n "__fish_seen_subcommand_from blame" \
    -l reverse -d "Walk history forward over a <start>..<end> range"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l oneline -d "Compact one-line log"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l abbrev-commit -d "Abbreviate commit ids"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l abbrev -d "Abbreviation length (default 7)"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l format -d "Output format (json)" -r -a json
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l author -d "Filter by author regex" -r
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l grep -d "Filter by message regex" -r
complete -c kit -n "__fish_seen_subcommand_from log" \
    -s F -l fixed-strings -d "Take patterns literally"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -s i -l regexp-ignore-case -d "Ignore case in patterns"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -s E -l extended-regexp -d "Extended regex (the default)"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l all-match -d "Require every --grep"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l invert-grep -d "Keep commits that do not match"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l since -d "Only commits at or after this date" -r
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l until -d "Only commits at or before this date" -r
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l no-merges -d "Hide merge commits from the output"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l first-parent -d "Follow only first parents"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l follow -d "Follow one file across renames"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -s L -d "Follow a range of lines: <start>,<end>:<file>" -r
complete -c kit -n "__fish_seen_subcommand_from log" \
    -s p -l patch -d "Show the patch of each commit"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l stat -d "Show the diffstat of each commit"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l decorate -d "Show the refs that name each commit"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l graph -d "Draw the commit graph in the left margin"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -l all -d "Start from HEAD and every branch, remote-tracking ref and tag"
complete -c kit -n "__fish_seen_subcommand_from log" \
    -s n -d "Limit number of commits" -r
complete -c kit -n "__fish_seen_subcommand_from reflog" \
    -l format -d "Output format (default|json)" -r -a "default json"
complete -c kit -n "__fish_seen_subcommand_from reflog" \
    -s n -d "Limit number of entries" -r
complete -c kit -n "__fish_seen_subcommand_from reflog" \
    -l recovery -d "List commits that amend, reset and rebase replaced"
complete -c kit -n "__fish_seen_subcommand_from push" \
    -l all -d "Mirror every local branch"
complete -c kit -n "__fish_seen_subcommand_from push" \
    -l tags -d "Push every local tag"
complete -c kit -n "__fish_seen_subcommand_from push" \
    -l delete -d "Delete a remote branch or tag"
complete -c kit -n "__fish_seen_subcommand_from push" \
    -l force -d "Overwrite the remote branch unconditionally (skip CAS)"
complete -c kit -n "__fish_seen_subcommand_from push" \
    -l force-with-lease -d "Overwrite only if the remote hasn't moved"
complete -c kit -n "__fish_seen_subcommand_from push" \
    -l dry-run -d "Show what would be pushed"
complete -c kit -n "__fish_seen_subcommand_from clone" \
    -l depth -x -d "Clone N generations from each branch tip"
complete -c kit -n "__fish_seen_subcommand_from clone" \
    -l sparse -d "Sparse checkout"
complete -c kit -n "__fish_seen_subcommand_from clone" \
    -l tags -d "Fetch every remote tag (the default)"
complete -c kit -n "__fish_seen_subcommand_from clone" \
    -l no-tags -d "Fetch no tags"
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -s v -l verbose -d "Show abbreviated id + subject"
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -l format -d "Output format" -xa "default json"
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -s d -d "Delete branch (safe)" -r
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -s D -d "Force-delete branch" -r
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -s m -d "Rename branch" -r
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -l list -d "List branches (explicit selector)"
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -l contains -d "Only branches whose tip contains COMMIT" -r
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -l no-contains -d "Only branches whose tip does NOT contain COMMIT" -r
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -l merged -d "Only branches merged into COMMIT (default HEAD)" -r
complete -c kit -n "__fish_seen_subcommand_from branch" \
    -l no-merged -d "Only branches NOT merged into COMMIT (default HEAD)" -r
complete -c kit -n "__fish_seen_subcommand_from tag" \
    -l annotate -s a -d "Create an annotated tag object"
complete -c kit -n "__fish_seen_subcommand_from tag" \
    -l sign -s s -d "Create a signed (Ed25519) tag object"
complete -c kit -n "__fish_seen_subcommand_from tag" \
    -l message -s m -d "Tag message" -r
complete -c kit -n "__fish_seen_subcommand_from tag" \
    -l delete -s d -d "Delete a tag" -r
complete -c kit -n "__fish_seen_subcommand_from tag" \
    -l author -d "Override tagger identity" -r
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l interactive -s i -d "Edit the todo list before replaying"
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l onto -d "Replay onto this revision" -r
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l autosquash -d "Fold fixup! and squash! commits into their targets"
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l no-autosquash -d "Ignore rebase.autosquash"
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l update-refs -d "Move the branches stacked on the replayed commits"
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l no-update-refs -d "Ignore rebase.updateRefs"
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l exec -s x -d "Run a shell command after each replayed commit" -r
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l continue -d "Continue an in-progress rebase"
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l skip -d "Skip the current commit"
complete -c kit -n "__fish_seen_subcommand_from rebase" \
    -l abort -d "Abort an in-progress rebase"
complete -c kit -n "__fish_seen_subcommand_from revert" \
    -l continue -d "Continue an in-progress revert"
complete -c kit -n "__fish_seen_subcommand_from revert" \
    -l abort -d "Abort an in-progress revert"
complete -c kit -n "__fish_seen_subcommand_from revert" \
    -l no-commit -s n -d "Stage the reverted tree without creating a commit"
complete -c kit -n "__fish_seen_subcommand_from merge" \
    -l continue -d "Continue an in-progress merge"
complete -c kit -n "__fish_seen_subcommand_from merge" \
    -l abort -d "Abort the in-progress merge"
complete -c kit -n "__fish_seen_subcommand_from merge" \
    -l no-commit -d "Merge but stop before creating the merge commit"
complete -c kit -n "__fish_seen_subcommand_from merge" \
    -l message -s m -d "Override the merge commit message" -r
complete -c kit -n "__fish_seen_subcommand_from merge" \
    -l strategy -s s -d "Merge strategy" -xa "ort recursive ours"
complete -c kit -n "__fish_seen_subcommand_from merge" -l strategy-option -s X -d "Resolve every conflict to one side" -xa "ours theirs"
complete -c kit -n "__fish_seen_subcommand_from cherry-pick" -l strategy-option -s X -d "Resolve every conflict to one side" -xa "ours theirs"
complete -c kit -n "__fish_seen_subcommand_from revert" -l strategy-option -s X -d "Resolve every conflict to one side" -xa "ours theirs"
complete -c kit -n "__fish_seen_subcommand_from rebase" -l strategy-option -s X -d "Resolve every conflict to one side" -xa "ours theirs"
complete -c kit -n "__fish_seen_subcommand_from cherry-pick" \
    -l continue -d "Continue an in-progress cherry-pick"
complete -c kit -n "__fish_seen_subcommand_from cherry-pick" \
    -l abort -d "Abort the in-progress cherry-pick"
complete -c kit -n "__fish_seen_subcommand_from cherry-pick" \
    -l no-commit -s n -d "Apply the change without creating a commit"
complete -c kit -n "__fish_seen_subcommand_from cherry-pick" \
    -l mainline -s m -d "Select the mainline parent (1-based) of a merge commit" -r
complete -c kit -n "__fish_seen_subcommand_from show" \
    -l stat -d "Show a diffstat instead of the full patch"
complete -c kit -n "__fish_seen_subcommand_from keygen" \
    -l algorithm -d "Algorithm: ed25519 (default), secp256k1, p256" -xa "ed25519 secp256k1 p256"
complete -c kit -n "__fish_seen_subcommand_from keygen" \
    -l force -d "Overwrite an existing key file"
complete -c kit -n "__fish_seen_subcommand_from keygen" \
    -l print-pubkey -d "Emit the canonical keyid on stdout"

# Subcommands of subcommands.
complete -c kit -n "__fish_seen_subcommand_from bisect; \
    and not __fish_seen_subcommand_from start good bad reset" \
    -a "start good bad reset"
complete -c kit -n "__fish_seen_subcommand_from rerere; \
    and not __fish_seen_subcommand_from status diff forget clear gc" \
    -a "status diff forget clear gc"
complete -c kit -n "__fish_seen_subcommand_from gc" -l dry-run -s n -d "Preview without deleting"
complete -c kit -n "__fish_seen_subcommand_from gc" -l grace-secs -d "Keep objects younger than SECS"
complete -c kit -n "__fish_seen_subcommand_from worktree; and not __fish_seen_subcommand_from add list remove prune move lock unlock repair" -a "add list remove prune move lock unlock repair"
complete -c kit -n "__fish_seen_subcommand_from stash; \
    and not __fish_seen_subcommand_from save push list pop apply drop clear show" \
    -a "save push list pop apply drop clear show"
complete -c kit -n "__fish_seen_subcommand_from remote; \
    and not __fish_seen_subcommand_from add set remove rename compact" \
    -a "add set remove rename compact"
complete -c kit -n "__fish_seen_subcommand_from key; \
    and not __fish_seen_subcommand_from generate list import export delete" \
    -a "generate list import export delete"
complete -c kit -n "__fish_seen_subcommand_from grant; \
    and not __fish_seen_subcommand_from create add list revoke" \
    -a "create add list revoke"
complete -c kit -n "__fish_seen_subcommand_from grant" -l cap
complete -c kit -n "__fish_seen_subcommand_from grant" -l grantee
complete -c kit -n "__fish_seen_subcommand_from grant" -l repo
complete -c kit -n "__fish_seen_subcommand_from grant" -l all
complete -c kit -n "__fish_seen_subcommand_from grant" -l refs
complete -c kit -n "__fish_seen_subcommand_from grant" -l audience
complete -c kit -n "__fish_seen_subcommand_from grant" -l ttl
complete -c kit -n "__fish_seen_subcommand_from grant" -l epoch
complete -c kit -n "__fish_seen_subcommand_from grant" -l offline
complete -c kit -n "__fish_seen_subcommand_from grant" -l remote
complete -c kit -n "__fish_seen_subcommand_from grant" -l store
complete -c kit -n "__fish_seen_subcommand_from grant" -l namespace
complete -c kit -n "__fish_seen_subcommand_from grant" -l scheme
complete -c kit -n "__fish_seen_subcommand_from grant" -l print-statement
complete -c kit -n "__fish_seen_subcommand_from grant" -l statement-file
complete -c kit -n "__fish_seen_subcommand_from grant" -l signature
complete -c kit -n "__fish_seen_subcommand_from grant" -l webauthn-assertion
complete -c kit -n "__fish_seen_subcommand_from grant" -l check
complete -c kit -n "__fish_seen_subcommand_from grant" -l json
complete -c kit -n "__fish_seen_subcommand_from grant" -l prune
complete -c kit -n "__fish_seen_subcommand_from grant" -l timeout
complete -c kit -n "__fish_seen_subcommand_from epoch; \
    and not __fish_seen_subcommand_from show bump" \
    -a "show bump"
complete -c kit -n "__fish_seen_subcommand_from epoch" -l by
complete -c kit -n "__fish_seen_subcommand_from epoch" -l namespace
complete -c kit -n "__fish_seen_subcommand_from epoch" -l audience
complete -c kit -n "__fish_seen_subcommand_from epoch" -l timeout
complete -c kit -n "__fish_seen_subcommand_from epoch" -l json
complete -c kit -n "__fish_seen_subcommand_from epoch" -l scheme
complete -c kit -n "__fish_seen_subcommand_from epoch" -l print-statement
complete -c kit -n "__fish_seen_subcommand_from epoch" -l statement-file
complete -c kit -n "__fish_seen_subcommand_from epoch" -l signature
complete -c kit -n "__fish_seen_subcommand_from epoch" -l webauthn-assertion
complete -c kit -n "__fish_seen_subcommand_from visibility; \
    and not __fish_seen_subcommand_from set" \
    -a "set"
complete -c kit -n "__fish_seen_subcommand_from visibility" -l statement
complete -c kit -n "__fish_seen_subcommand_from visibility" -l audience
complete -c kit -n "__fish_seen_subcommand_from visibility" -l timeout
complete -c kit -n "__fish_seen_subcommand_from visibility" -l scheme
complete -c kit -n "__fish_seen_subcommand_from visibility" -l print-statement
complete -c kit -n "__fish_seen_subcommand_from visibility" -l statement-file
complete -c kit -n "__fish_seen_subcommand_from visibility" -l signature
complete -c kit -n "__fish_seen_subcommand_from visibility" -l webauthn-assertion
complete -c kit -n "__fish_seen_subcommand_from self; \
    and not __fish_seen_subcommand_from update" \
    -a "update"
complete -c kit -n "__fish_seen_subcommand_from self; \
    and __fish_seen_subcommand_from update" \
    -l version -d "Pin to a release tag"
complete -c kit -n "__fish_seen_subcommand_from self; \
    and __fish_seen_subcommand_from update" \
    -l check -d "Only report whether an update is available"
complete -c kit -n "__fish_seen_subcommand_from self; \
    and __fish_seen_subcommand_from update" \
    -l allow-downgrade -d "Allow an explicit --version pin to downgrade"
complete -c kit -n "__fish_seen_subcommand_from self; \
    and __fish_seen_subcommand_from update" \
    -l format -d "Output format" -a "human json"

complete -c kit -n "__fish_seen_subcommand_from verify; and not __fish_seen_subcommand_from git closure" -l full -d "Check all ancestor signatures"
complete -c kit -n "__fish_seen_subcommand_from verify; and not __fish_seen_subcommand_from git closure" -l trusted -d "Require a listed signer for the named object"
complete -c kit -n "__fish_seen_subcommand_from verify; and not __fish_seen_subcommand_from git closure" -l trust-roots -r -d "Trust roots path"

complete -c kit -n "__fish_seen_subcommand_from trust; and not __fish_seen_subcommand_from add list remove" -a "add list remove"
complete -c kit -n "__fish_seen_subcommand_from trust; and __fish_seen_subcommand_from add list remove" -l trust-roots -r -d "Trust roots path"
complete -c kit -n "__fish_seen_subcommand_from trust; and __fish_seen_subcommand_from add" -l kind -x -a "ed25519 p256-sec1 secp256k1"
complete -c kit -n "__fish_seen_subcommand_from trust; and __fish_seen_subcommand_from add" -l force -d "Replace a registered key"
complete -c kit -n "__fish_seen_subcommand_from trust; and __fish_seen_subcommand_from list" -l json -d "List entries as JSON"
complete -c kit -n "__fish_seen_subcommand_from trust; and __fish_seen_subcommand_from remove" -l yes -d "Confirm removal"

# attest / verify-attest flags.
complete -c kit -n "__fish_seen_subcommand_from verify-attest" -l predicate-type -x -d "Require an exact predicate type"
complete -c kit -n "__fish_seen_subcommand_from verify-attest" -l format -x -a "default json" -d "Output format"
complete -c kit -n "__fish_seen_subcommand_from attest" \
    -l commit -d "Commit hash" -r
complete -c kit -n "__fish_seen_subcommand_from attest" \
    -l algorithm -d "Signing algorithm" -r
complete -c kit -n "__fish_seen_subcommand_from attest" \
    -l signer -d "Signer kind" -r
complete -c kit -n "__fish_seen_subcommand_from attest" \
    -l predicate-type -d "Predicate type URI" -r
complete -c kit -n "__fish_seen_subcommand_from attest" \
    -l predicate-file -d "Predicate file path" -r
complete -c kit -n "__fish_seen_subcommand_from attest" \
    -l additional-signer -d "Additional signer spec" -r
complete -c kit -n "__fish_seen_subcommand_from attest" \
    -l external-signer-arg -d "Arg for the external signer (repeatable; replaces config)" -r
complete -c kit -n "__fish_seen_subcommand_from verify-attest" \
    -l commit -d "Commit hash" -r
complete -c kit -n "__fish_seen_subcommand_from verify-attest" \
    -l trust-roots -d "Trust roots path" -r
complete -c kit -n "__fish_seen_subcommand_from verify-attest" \
    -l algorithm -d "Algorithm filter" -r

# prove / verify-proof / closure.
complete -c kit -n "__fish_seen_subcommand_from prove" \
    -l chunk -d "Chunk index" -r
complete -c kit -n "__fish_seen_subcommand_from prove" \
    -l range -d "Byte range OFFSET:LEN" -r
complete -c kit -n "__fish_seen_subcommand_from prove" \
    -s o -l output -d "Write bundle to file" -r
complete -c kit -n "__fish_seen_subcommand_from prove" \
    -l format -d "Output format" -xa "default json"
complete -c kit -n "__fish_seen_subcommand_from verify-proof" \
    -l expect-path -d "Require this authenticated path" -r
complete -c kit -n "__fish_seen_subcommand_from verify-proof" \
    -l trusted -d "Cross-check signer against trust-roots"
complete -c kit -n "__fish_seen_subcommand_from verify-proof" \
    -l trust-roots -d "Trust-roots TOML" -r
complete -c kit -n "__fish_seen_subcommand_from verify-proof" \
    -l format -d "Output format" -xa "default json"
complete -c kit -n "__fish_seen_subcommand_from verify-proof" \
    -l payload-out -d "Write verified payload bytes" -r
complete -c kit -n "__fish_seen_subcommand_from closure; and not __fish_seen_subcommand_from export verify repair-indexes" \
    -a "export verify repair-indexes"
complete -c kit -n "__fish_seen_subcommand_from closure; and __fish_seen_subcommand_from export" \
    -l history -d "Full ancestry (history mode)"
complete -c kit -n "__fish_seen_subcommand_from closure; and __fish_seen_subcommand_from export" \
    -l branch -d "Record the branch of the root" -x
complete -c kit -n "__fish_seen_subcommand_from closure; and __fish_seen_subcommand_from export" \
    -l since -d "Leave out what this commit reaches" -x
complete -c kit -n "__fish_seen_subcommand_from closure; and __fish_seen_subcommand_from export" \
    -s o -l output -d "Output directory" -r
complete -c kit -n "__fish_seen_subcommand_from closure; and __fish_seen_subcommand_from export" \
    -l force -d "Overwrite a non-empty directory"
complete -c kit -n "__fish_seen_subcommand_from closure; and __fish_seen_subcommand_from verify" \
    -l from -d "Closure directory" -r
complete -c kit -n "__fish_seen_subcommand_from closure; and __fish_seen_subcommand_from verify" \
    -l history -d "History vs snapshot mode (local store)"
complete -c kit -n "__fish_seen_subcommand_from closure; and __fish_seen_subcommand_from verify" \
    -l show-unreferenced -d "Show unreferenced objects (local mode)"
complete -c kit -n "__fish_seen_subcommand_from closure; and __fish_seen_subcommand_from export verify" \
    -l format -d "Output format" -xa "default json"

# git (bridge) flags.
complete -c kit -n "__fish_seen_subcommand_from git" -a export -d "Export refs to a git mirror"
complete -c kit -n "__fish_seen_subcommand_from git" -a import -d "Import a git upstream as a signed fork"
complete -c kit -n "__fish_seen_subcommand_from git" -a fetch -d "Update tracking refs from the upstream"
complete -c kit -n "__fish_seen_subcommand_from git" -a pull -d "Fetch and fast-forward the current branch"
complete -c kit -n "__fish_seen_subcommand_from git" -a verify -d "Audit bridge state against the local store"
complete -c kit -n "__fish_seen_subcommand_from git" -a status -d "Show bridge state dirs"
complete -c kit -n "__fish_seen_subcommand_from git" -a format-patch -d "Render commits as git am-able patches"
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l key -d "Import signing key path" -r
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l remote-name -d "Bridge state name (export: mirror, import: upstream)" -r
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l ref -d "Full ref name to export" -r
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l no-attest -d "Skip provenance attestations"
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l algorithm -d "Attestation algorithm" -xa "ed25519 secp256k1 p256"
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l signer -d "Attestation signer kind" -xa "repo-key external keystore"
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l json -d "Machine-readable output"
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l passthrough -d "Fork mode: re-emit imported objects as original sha1s"
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l fork-audit -d "Re-derive referenced content during verify"
complete -c kit -n "__fish_seen_subcommand_from git" \
    -l stdout -d "Print patches to stdout"
complete -c kit -n "__fish_seen_subcommand_from git" \
    -s o -l output-directory -d "Patch output directory" -r

# Generic --help on any subcommand.
complete -c kit -n "__fish_seen_subcommand_from $__kit_subcommands" \
    -l help -d "Show help for this subcommand"

# --- git-UX-parity additions -------------------------------------------------
# New commands.
complete -c kit -n "__fish_seen_subcommand_from switch" -s c -d "Create a new branch and switch to it" -r
complete -c kit -n "__fish_seen_subcommand_from switch" -s C -d "Create-or-reset a branch and switch to it" -r
complete -c kit -n "__fish_seen_subcommand_from checkout" -s b -d "Create a branch and switch to it" -r
complete -c kit -n "__fish_seen_subcommand_from checkout" -s B -d "Create-or-reset a branch and switch to it" -r
complete -c kit -n "__fish_seen_subcommand_from checkout" -s f -l force -d "Discard local changes that block the switch"
complete -c kit -n "__fish_seen_subcommand_from merge-base" -l is-ancestor -d "Test ancestry: exit 0/1, no output"
complete -c kit -n "__fish_seen_subcommand_from rev-list; and not __fish_seen_subcommand_from trust" -l count -d "Print the number of commits"
complete -c kit -n "__fish_seen_subcommand_from rev-list; and not __fish_seen_subcommand_from trust" -s n -l max-count -d "Limit number of commits" -r
# New flags on existing commands.
complete -c kit -n "__fish_seen_subcommand_from diff" -l exit-code -d "Exit 1 when there are differences"
complete -c kit -n "__fish_seen_subcommand_from diff" -l quiet -d "Like --exit-code but print nothing"
complete -c kit -n "__fish_seen_subcommand_from branch" -l show-current -d "Print the current branch name"
complete -c kit -n "__fish_seen_subcommand_from tag" -s l -l list -d "List tags, optional glob pattern"
complete -c kit -n "__fish_seen_subcommand_from commit" -s q -l quiet -d "Suppress the commit summary"
complete -c kit -n "__fish_seen_subcommand_from push" -s f -d "Overwrite the remote branch (skip CAS)"
complete -c kit -n "__fish_seen_subcommand_from push" -s u -l set-upstream -d "Record the pushed remote as upstream"
complete -c kit -n "__fish_seen_subcommand_from remote" -s v -l verbose -d "List remotes with URLs and direction"
complete -c kit -n "__fish_seen_subcommand_from remote" -a "get-url set-url" -d "Read/change a remote URL"
complete -c kit -n "__fish_seen_subcommand_from diff" -l color -d "Colorize patch (always|auto|never)" -xa "always auto never"
complete -c kit -n "__fish_seen_subcommand_from diff" -l no-color -d "Disable colorized output"
complete -c kit -n "__fish_seen_subcommand_from reset" -s q -l quiet -d "Suppress the HEAD-is-now-at summary"

# Flags added in 0.8.0.
complete -c kit -n "__fish_seen_subcommand_from init" -s q -l quiet -d "Print nothing on success"
complete -c kit -n "__fish_seen_subcommand_from init" -F
complete -c kit -n "__fish_seen_subcommand_from commit" -l allow-empty -d "Accept a first commit with nothing staged"
complete -c kit -n "__fish_seen_subcommand_from branch" -s u -l set-upstream-to -d "Track a remote branch" -r
complete -c kit -n "__fish_seen_subcommand_from branch" -l unset-upstream -d "Stop tracking a remote branch"
complete -c kit -n "__fish_seen_subcommand_from branch" -s r -l remotes -d "List remote-tracking branches"
complete -c kit -n "__fish_seen_subcommand_from branch" -s a -l all -d "List local and remote-tracking branches"
complete -c kit -n "__fish_seen_subcommand_from revert" -l mainline -s m -d "Select the mainline parent (1-based) of a merge commit" -r
complete -c kit -n "__fish_seen_subcommand_from revert" -l format -d "Output format" -xa "default json"
complete -c kit -n "__fish_seen_subcommand_from pull; and not __fish_seen_subcommand_from git" -l all -d "Pull from every configured remote"
complete -c kit -n "__fish_seen_subcommand_from pull; and not __fish_seen_subcommand_from git" -l rebase -d "Replay the current branch onto the fetched branch"
complete -c kit -n "__fish_seen_subcommand_from pull; and not __fish_seen_subcommand_from git" -l no-ff -d "Always create a merge commit"
complete -c kit -n "__fish_seen_subcommand_from pull; and not __fish_seen_subcommand_from git" -l strategy-option -s X -d "Resolve every conflict to one side" -xa "ours theirs"
complete -c kit -n "__fish_seen_subcommand_from pull; and not __fish_seen_subcommand_from git" -l tags -d "Fetch every remote tag (the default)"
complete -c kit -n "__fish_seen_subcommand_from pull; and not __fish_seen_subcommand_from git" -l no-tags -d "Fetch no tags"
complete -c kit -n "__fish_seen_subcommand_from pull; and not __fish_seen_subcommand_from git" -l no-verify-signatures -d "Skip signature verification of fetched objects"
complete -c kit -n "__fish_seen_subcommand_from pull; and not __fish_seen_subcommand_from git" -l format -d "Output format" -xa "default json"
complete -c kit -n "__fish_seen_subcommand_from pull; and not __fish_seen_subcommand_from git" -s q -l quiet -d "Suppress transfer progress output"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -l all -d "Fetch from every configured remote"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -s p -l prune -d "Delete remote-tracking refs gone from the remote"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -l tags -d "Fetch every remote tag (the default)"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -l no-tags -d "Fetch no tags"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -l depth -x -d "Fetch N generations from each branch tip"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -l deepen -x -d "Fetch N more generations below the shallow boundary"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -l unshallow -d "Fetch the whole history"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -l no-verify-signatures -d "Skip signature verification of fetched objects"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -l format -d "Output format" -xa "default json"
complete -c kit -n "__fish_seen_subcommand_from fetch; and not __fish_seen_subcommand_from git" -s q -l quiet -d "Suppress transfer progress output"
complete -c kit -n "__fish_seen_subcommand_from worktree; and __fish_seen_subcommand_from list" -l porcelain -d "Stable, script-friendly output"
complete -c kit -n "__fish_seen_subcommand_from worktree; and __fish_seen_subcommand_from remove move" -s f -l force -d "Override the safety check (twice for a locked tree)"
complete -c kit -n "__fish_seen_subcommand_from worktree; and __fish_seen_subcommand_from prune" -l dry-run -d "Report what would be pruned"
complete -c kit -n "__fish_seen_subcommand_from worktree; and __fish_seen_subcommand_from lock" -l reason -d "Why the tree is locked" -r

function __kit_argument_names
    set -l words (commandline -opc)
    command kit __complete $words[2..-1] 2>/dev/null
end
complete -c kit -n 'test (count (commandline -opc)) -gt 1' -a '(__kit_argument_names)'
complete -c kit -n "__fish_seen_subcommand_from stash" -s u -l include-untracked -d "Include non-ignored untracked files"
complete -c kit -n "__fish_seen_subcommand_from stash" -s a -l all -d "Also stash ignored files"
complete -c kit -n "__fish_seen_subcommand_from stash" -a branch -d "Branch from the stash's base and pop it"
complete -c kit -n "__fish_seen_subcommand_from switch checkout" -a "- '@{-1}'" -d "Return to the previous HEAD"
complete -c kit -n "__fish_seen_subcommand_from config" -l get-regexp -d "List set keys whose names match a regex" -r
