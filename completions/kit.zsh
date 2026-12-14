#compdef kit
# kit(1) zsh completion
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Install: place this file somewhere on $fpath (for example
# /usr/local/share/zsh/site-functions/_kit on macOS Homebrew), then
# restart zsh or run `compinit`.
#
# Argument names come from the private, local-only kit __complete helper.

_kit() {
    if (( CURRENT > 2 )) && [[ $PREFIX != -* ]]; then
        local -a names
        names=("${(@f)$(kit __complete "${words[@]:1:$((CURRENT - 2))}" 2>/dev/null)}")
        if (( ${#names} )) && [[ -n $names[1] ]]; then
            if (( CURRENT == 3 )) && [[ $words[2] == switch || $words[2] == checkout ]]; then
                names+=('-' '@{-1}')
            fi
            compadd -a names
            return
        fi
    fi
    local -a commands
    commands=(
        'init:Create a new kit repository'
        'add:Stage files for the next commit (-A/-u, multi-path)'
        'rm:Remove path(s) and stage the deletion (--cached/-r/-f)'
        'mv:Move/rename tracked path(s) and stage it (-f to overwrite)'
        'restore:Discard worktree changes for path(s), or --staged to unstage'
        'reset:Move HEAD (--soft) or HEAD + index (--mixed) to a commit'
        'hash:Hash a file and store it as a blob'
        'cat:Display an object by its hash'
        'cat-file:Show an object'\''s type (-t), size (-s), content (-p), or --batch'
        'show:Display objects (commit+diff, tag, tree, blob); default HEAD'
        'tree:Snapshot working directory as a tree object'
        'ls-tree:List a tree'\''s entries (-r recurse, -z NUL)'
        'ls-files:List tracked or untracked files'
        'rev-parse:Resolve revisions to object ids'
        'rev-list:List commit ids reachable from a revision'
        'merge-base:Find a common ancestor of two commits'
        'show-ref:List refs as <hash> <refname> (--heads/--tags)'
        'for-each-ref:Iterate refs with an optional --format'
        'symbolic-ref:Read or write a symbolic ref (e.g. HEAD)'
        'update-ref:Create, update, or delete a ref (guarded)'
        'ref:List refs, or resolve one to its hash'
        'commit:Create a signed commit'
        'log:Show commit history'
        'reflog:Show a branch movement history (read-only)'
        'status:Show staged and working tree changes'
        'diff:Show changes'
        'branch:List, create, rename, or delete branches'
        'checkout:Switch HEAD to a branch and restore files'
        'switch:Switch branches (git switch)'
        'clean:Remove untracked files (-n preview, -f delete, -d dirs, -x/-X ignored)'
        'tag:List/create/delete tags (-a/-s/-m for annotated/signed)'
        'config:Show or set configuration values'
        'merge:Merge a branch into HEAD'
        'push:Push to remote'
        'pull:Pull changes from remote'
        'fetch:Download from remote without merging'
        'stash:Stash working-dir changes'
        'worktree:Manage linked working trees'
        'clone:Clone a repository'
        'remote:Show, add, remove, or rename remotes'
        'key:Manage user-scoped keystore keys (generate/list/import/export/delete)'
        'grant:Issue, import, list and revoke write and read grants'
        'epoch:Show or advance a namespace grant epoch on a remote'
        'visibility:Switch a repository between public and private'
        'keygen:Generate a new Ed25519 signing keypair'
        'cherry-pick:Apply a commit to the current branch'
        'revert:Create a new commit undoing a previous commit'
        'rebase:Replay commits onto a different base'
        'bisect:Binary search for a bad commit'
        'rerere:Reuse recorded conflict resolutions'
        'gc:Reclaim unreachable objects'
        'sparse-checkout:Manage sparse checkout patterns'
        'serve:Start SSH transport server (internal)'
        'mcp:Start a Model Context Protocol server on stdio for MCP clients'
        'git:Git-bridge subcommands (git export, feature-gated)'
        'grep:Print lines of tracked files that match a pattern'
        'shortlog:Group commits by author'
        'range-diff:Compare two versions of a series'
        'archive:Write the tree of a revision as a tar archive'
        'describe:Name a commit after the nearest tag'
        'apply:Apply patches to the worktree, the index or both'
        'am:Apply a mailbox of patches as commits'
        'blame:Show line-level commit attribution'
        'prove:Build a disclosure bundle for a path, chunk, or byte range'
        'trust:Manage the trust registry'
        'verify:Verify the signature on a commit'
        'verify-proof:Verify a disclosure bundle against a trusted commit id'
        'closure:Export or verify a commit object-set closure'
        'attest:Produce a signed DSSE attestation for a commit'
        'verify-attest:Require a matching trusted attestation'
        'self:Self-management (self update)'
        'version:Print version'
        'help:Show help text'
    )

    # Top-level flags. --version/-V are aliases of the `version` subcommand.
    _arguments -C \
        '(-h --help)'{-h,--help}'[show help]' \
        '(-V --version)'{-V,--version}'[print version]' \
        '1: :->command' \
        '*::arg:->args' \
        && return 0

    case $state in
        command)
            _describe -t commands 'kit command' commands && return 0
            ;;
        args)
            case $words[1] in
                init)
                    _arguments \
                        '(-q --quiet)'{-q,--quiet}'[print nothing on success]' \
                        '--help[show help]' \
                        '1:directory:_files -/'
                    ;;
                add)
                    _arguments \
                        '(-A --all)'{-A,--all}'[stage all changes incl. deletions]' \
                        '(-u --update)'{-u,--update}'[restage only tracked files]' \
                        '(-f --force)'{-f,--force}'[stage an ignored path]' \
                        '(-n --dry-run)'{-n,--dry-run}'[show what would be staged]' \
                        '(-p --patch)'{-p,--patch}'[interactively choose hunks to stage]' \
                        '--help[show help]' \
                        '*:file:_files'
                    ;;
                rm)
                    _arguments \
                        '--cached[stage removal only; keep worktree file]' \
                        '(-r --recursive)'{-r,--recursive}'[remove a directory recursively]' \
                        '(-f --force)'{-f,--force}'[remove even if locally modified]' \
                        '--help[show help]' \
                        '*:file:_files'
                    ;;
                mv)
                    _arguments \
                        '(-f --force)'{-f,--force}'[overwrite an existing destination]' \
                        '--help[show help]' \
                        '*:file:_files'
                    ;;
                restore)
                    _arguments \
                        '(-S --staged)'{-S,--staged}'[unstage: restore index entry from HEAD]' \
                        '(-W --worktree)'{-W,--worktree}'[restore the worktree file]' \
                        '--source[restore content from this revision]:rev:' \
                        '(-f --force)'{-f,--force}'[overwrite locally-modified files]' \
                        '--help[show help]' \
                        '*:file:_files'
                    ;;
                reset)
                    _arguments \
                        '(--soft --mixed --hard)--soft[move HEAD only; keep index and worktree]' \
                        '(--soft --mixed --hard)--mixed[move HEAD and reset the index (default)]' \
                        '(--soft --mixed --hard)--hard[also reset the worktree (keeps untracked)]' \
                        '(-f --force)'{-f,--force}'[with --hard, discard dirty/staged content]' \
                        '(-q --quiet)'{-q,--quiet}'[suppress the HEAD-is-now-at summary]' \
                        '--help[show help]' \
                        '*:commit:'
                    ;;
                clean)
                    _arguments \
                        '(-n --dry-run)'{-n,--dry-run}'[preview without deleting]' \
                        '(-f --force)'{-f,--force}'[actually delete (required)]' \
                        '-d[also remove untracked directories]' \
                        '(-x -X)-x[also remove ignored files]' \
                        '(-x -X)-X[remove only ignored files]' \
                        '--help[show help]' \
                        '*:file:_files'
                    ;;
                diff)
                    _arguments \
                        '(--staged --cached)'{--staged,--cached}'[diff HEAD vs the staged index]' \
                        '(--name-only --name-status --stat)--name-only[list changed paths only]' \
                        '(--name-only --name-status --stat)--name-status[list status letter + path]' \
                        '(--name-only --name-status --stat)--stat[diffstat: counts + graph + summary]' \
                        '--merge-base[diff against the merge base of the revisions]' \
                        '(--exit-code --quiet)--exit-code[exit 1 when there are differences]' \
                        '(--exit-code --quiet)--quiet[like --exit-code but print nothing]' \
                        '(--color --no-color)--color[colorize patch: always|auto|never]::when:(always auto never)' \
                        '(--color --no-color)--no-color[disable colorized output]' \
                        '(-w --ignore-all-space)'{-w,--ignore-all-space}'[ignore whitespace when comparing lines]' \
                        '(-b --ignore-space-change)'{-b,--ignore-space-change}'[ignore changes in the amount of whitespace]' \
                        '(-U --unified)'{-U,--unified}'[context lines around each hunk (default 3)]:n:' \
                        '-z[NUL-terminate name-only/name-status records, raw paths]' \
                        '(-M --find-renames --no-renames)'{-M-,--find-renames=-}'[detect renames at a similarity threshold (default 50%)]::threshold:' \
                        '(-M --find-renames --no-renames)--no-renames[turn off rename detection]' \
                        '-l-[rename candidate limit (default 1000, 0 for none)]:n:' \
                        '--help[show help]' \
                        '*:file:_files'
                    ;;
                switch)
                    _arguments \
                        '(-c -C)-c[create a new branch and switch to it]:new:' \
                        '(-c -C)-C[create-or-reset a branch and switch to it]:new:' \
                        '--help[show help]' \
                        '1:target:(- @{-1})'
                    ;;
                checkout)
                    _arguments \
                        '(-b -B)-b[create a branch and switch to it]:new:' \
                        '(-b -B)-B[create-or-reset a branch and switch to it]:new:' \
                        '(-f --force)'{-f,--force}'[discard local changes that block the switch]' \
                        '--help[show help]' \
                        '1:target:(- @{-1})'
                    ;;
                merge-base)
                    _arguments \
                        '--is-ancestor[test ancestry: exit 0/1, no output]' \
                        '--help[show help]'
                    ;;
                rev-list)
                    _arguments \
                        '--count[print the number of commits]' \
                        '(-n --max-count)'{-n,--max-count=}'[limit number of commits]:count:' \
                        '--help[show help]'
                    ;;
                cat-file)
                    _arguments \
                        '(-t -s -p --batch)-t[print object type]' \
                        '(-t -s -p --batch)-s[print object size]' \
                        '(-t -s -p --batch)-p[pretty-print object content]' \
                        '(-t -s -p --batch)--batch[read object names from stdin]' \
                        '--help[show help]' \
                        '*:object:'
                    ;;
                ls-tree)
                    _arguments \
                        '-r[recurse into sub-trees]' \
                        '-z[NUL-terminate records, raw paths]' \
                        '--help[show help]' \
                        '*:tree-ish:'
                    ;;
                ls-files)
                    _arguments \
                        '(-s --stage)'{-s,--stage}'[show stage info]' \
                        '-z[NUL-terminate records, raw paths]' \
                        '--others[list untracked worktree files]' \
                        '--ignored[show only ignored files]' \
                        '--exclude-standard[drop .kitignore-ignored files]' \
                        '--help[show help]'
                    ;;
                rev-parse)
                    _arguments \
                        '--short=[abbreviate to N chars]:N:' \
                        '--abbrev-ref[print the short symbolic name]' \
                        '--show-toplevel[print the repository root]' \
                        '--is-shallow-repository[print whether the repository is shallow]' \
                        '--verify[require one revision that resolves]' \
                        '(-q --quiet)'{-q,--quiet}'[with --verify, print no message]' \
                        '--help[show help]' \
                        '*:rev:'
                    ;;
                show-ref)
                    _arguments \
                        '--heads[only refs/heads]' \
                        '--tags[only refs/tags]' \
                        '--help[show help]' \
                        '*:pattern:'
                    ;;
                for-each-ref)
                    _arguments \
                        '--format=[output format with %(atom) tokens]:fmt:' \
                        '--help[show help]' \
                        '*:pattern:'
                    ;;
                symbolic-ref)
                    _arguments \
                        '--short[print the short ref name]' \
                        '--help[show help]' \
                        '*:name:'
                    ;;
                update-ref)
                    _arguments \
                        '(-d --delete)'{-d,--delete}'[delete the ref]' \
                        '--help[show help]' \
                        '*:ref:'
                    ;;
                ref)
                    _values 'ref subcommand' \
                        'list[list every ref'\''s full name and resolved hash]' \
                        'cat[print the resolved hash for one ref]'
                    ;;
                status)
                    _arguments \
                        '--porcelain=-[machine-readable XY output]::version:(v1 v2)' \
                        '(-s --short)'{-s,--short}'[short format; alias for --porcelain=v1]' \
                        '-z[NUL-terminate records; raw unquoted paths]' \
                        '(--find-renames --no-renames)--find-renames=-[detect renames at a similarity threshold (default 50%)]::threshold:' \
                        '(--find-renames --no-renames)--no-renames[turn off rename detection]' \
                        '--help[show help]'
                    ;;
                commit)
                    _arguments \
                        '(-a --all)'{-a,--all}'[stage tracked changes before committing]' \
                        '--allow-empty[accept a first commit with nothing staged]' \
                        '(--fixup --squash)--amend[replace HEAD instead of adding a new commit]' \
                        '(--amend --squash)--fixup[make a fixup! commit for rebase --autosquash]:revision:' \
                        '(--amend --fixup)--squash[make a squash! commit for rebase --autosquash]:revision:' \
                        '(-m --message)-m[commit message]:message:' \
                        '(-F --file)'{-F,--file}'[read the commit message from a file (- for stdin)]:file:_files' \
                        '--author[override the author identity]:spec:' \
                        '(-q --quiet)'{-q,--quiet}'[suppress the commit summary]' \
                        '--help[show help]'
                    ;;
                blame)
                    _arguments \
                        '--format[output format]:format:(default json)' \
                        '-L[restrict to a line range]:range:' \
                        '--lines[restrict to a line range]:range:' \
                        '-w[ignore whitespace when matching]' \
                        '--ignore-whitespace[ignore whitespace when matching]' \
                        '-M[detect lines moved within the file]' \
                        '--find-moves[detect lines moved within the file]' \
                        '*-C[detect lines copied from other files (repeatable)]' \
                        '*--find-copies[detect lines copied from other files (repeatable)]' \
                        '*--ignore-rev[skip a noise commit during attribution]:rev:' \
                        '*--ignore-revs-file[skip commits listed in a file]:file:_files' \
                        '--ignore-rev-precise[content-addressed ignore-rev fall-through (requires --ignore-rev)]' \
                        '--first-parent[follow only first parents (disable merge-aware blame)]' \
                        '--reverse[walk history forward over a <start>..<end> range]' \
                        '--help[show help]' \
                        '*:file:_files'
                    ;;
                log)
                    _arguments \
                        '--oneline[condensed output]' \
                        '--abbrev-commit[abbreviate commit ids]' \
                        '--abbrev[set abbreviation length]:length:' \
                        '--format[output format]:format:(json)' \
                        '*--author[filter by author regex]:pattern:' \
                        '*--grep[filter by message regex]:pattern:' \
                        '(-F --fixed-strings)'{-F,--fixed-strings}'[take patterns literally]' \
                        '(-i --regexp-ignore-case)'{-i,--regexp-ignore-case}'[ignore case in patterns]' \
                        '(-E --extended-regexp)'{-E,--extended-regexp}'[extended regex (default)]' \
                        '--all-match[require every --grep]' \
                        '--invert-grep[keep commits that do not match]' \
                        '--since[only commits at or after this date]:date:' \
                        '--until[only commits at or before this date]:date:' \
                        '--no-merges[hide merge commits from the output]' \
                        '--first-parent[follow only first parents]' \
                        '(-p --patch --stat)'{-p,--patch}'[show the patch of each commit]' \
                        '(-p --patch --stat)--stat[show the diffstat of each commit]' \
                        '--decorate[show the refs that name each commit]' \
                        '--graph[draw the commit graph in the left margin]' \
                        '--all[start from every ref and HEAD]' \
                        '--follow[follow one file across renames]' \
                        '-n[limit number of commits]:count:' \
                        '--help[show help]'
                    ;;
                reflog)
                    _arguments \
                        '--format[output format]:format:(default json)' \
                        '-n[limit number of entries]:count:' \
                        '--recovery[list commits that amend, reset and rebase replaced]' \
                        '--help[show help]' \
                        '1:ref:'
                    ;;
                pull)
                    _arguments \
                        '--all[pull from every configured remote]' \
                        '(--rebase --no-ff)--rebase[replay the current branch onto the fetched branch]' \
                        '(--rebase --no-ff)--no-ff[always create a merge commit]' \
                        '(-X --strategy-option)'{-X,--strategy-option}'[resolve every conflict to one side]:option:(ours theirs)' \
                        '(--tags --no-tags)--tags[fetch every remote tag (the default)]' \
                        '(--tags --no-tags)--no-tags[fetch no tags]' \
                        '--no-verify-signatures[skip signature verification of fetched objects]' \
                        '--format[output format]:format:(default json)' \
                        '(-q --quiet)'{-q,--quiet}'[suppress transfer progress output]' \
                        '--help[show help]' \
                        '1:remote:'
                    ;;
                fetch)
                    _arguments \
                        '--all[fetch from every configured remote]' \
                        '(-p --prune)'{-p,--prune}'[delete remote-tracking refs gone from the remote]' \
                        '(--tags --no-tags)--tags[fetch every remote tag (the default)]' \
                        '(--tags --no-tags)--no-tags[fetch no tags]' \
                        '(--deepen --unshallow)--depth[fetch N generations from each branch tip]:N:' \
                        '(--depth --unshallow)--deepen[fetch N more generations below the shallow boundary]:N:' \
                        '(--depth --deepen)--unshallow[fetch the whole history]' \
                        '--no-verify-signatures[skip signature verification of fetched objects]' \
                        '--format[output format]:format:(default json)' \
                        '(-q --quiet)'{-q,--quiet}'[suppress transfer progress output]' \
                        '--help[show help]' \
                        '1:remote:'
                    ;;
                push)
                    _arguments \
                        '(--tags)--all[mirror every local branch]' \
                        '(--all -u --set-upstream)--tags[push every local tag]' \
                        '(--all --tags -f --force --force-with-lease -u --set-upstream)--delete[delete a remote branch or tag]' \
                        '(-f --force --force-with-lease)-f[overwrite the remote branch unconditionally]' \
                        '(-u --set-upstream)'{-u,--set-upstream}'[record the pushed remote as upstream]' \
                        '(--force --force-with-lease)--force[overwrite the remote branch unconditionally (skip CAS)]' \
                        '(--force --force-with-lease)--force-with-lease[overwrite only if the remote has not moved]' \
                        '--dry-run[show what would be pushed]' \
                        '--help[show help]'
                    ;;
                clone)
                    _arguments \
                        '--depth[clone N generations from each branch tip]:N:' \
                        '--sparse[sparse-checkout pattern]:pattern:' \
                        '(--tags --no-tags)--tags[fetch every remote tag (the default)]' \
                        '(--tags --no-tags)--no-tags[fetch no tags]' \
                        '--help[show help]'
                    ;;
                branch)
                    _arguments \
                        '(-v --verbose)'{-v,--verbose}'[show abbreviated id + subject]' \
                        '-d[delete branch (safe)]:branch:' \
                        '-D[force-delete branch]:branch:' \
                        '-m[rename branch]:branch:' \
                        '(-u --set-upstream-to)'{-u,--set-upstream-to=}'[track a remote branch]:upstream:' \
                        '--unset-upstream[stop tracking a remote branch]' \
                        '(-r --remotes -a --all)'{-r,--remotes}'[list remote-tracking branches]' \
                        '(-r --remotes -a --all)'{-a,--all}'[list local and remote-tracking branches]' \
                        '--list[list branches (explicit selector)]' \
                        '--contains[only branches whose tip contains COMMIT]::commit:' \
                        '--no-contains[only branches whose tip does NOT contain COMMIT]::commit:' \
                        '--merged[only branches merged into COMMIT (default HEAD)]::commit:' \
                        '--no-merged[only branches NOT merged into COMMIT (default HEAD)]::commit:' \
                        '--show-current[print the current branch name]' \
                        '--format[output format]:format:(default json)' \
                        '--help[show help]'
                    ;;
                tag)
                    _arguments \
                        '(-a --annotate)'{-a,--annotate}'[create an annotated tag object]' \
                        '(-s --sign)'{-s,--sign}'[create a signed (Ed25519) tag object]' \
                        '(-m --message)'{-m,--message}'[tag message]:message:' \
                        '(-d --delete)'{-d,--delete}'[delete a tag]' \
                        '(-l --list)'{-l,--list}'[list tags, optional glob pattern]' \
                        '--author[override tagger identity]:spec:' \
                        '--help[show help]'
                    ;;
                rebase)
                    _arguments \
                        '(-i --interactive)'{-i,--interactive}'[edit the todo list before replaying]' \
                        '(--no-autosquash)--autosquash[fold fixup! and squash! commits into their targets]' \
                        '(--autosquash)--no-autosquash[ignore rebase.autosquash]' \
                        '(--no-update-refs)--update-refs[move the branches stacked on the replayed commits]' \
                        '(--update-refs)--no-update-refs[ignore rebase.updateRefs]' \
                        '--onto[replay onto this revision instead of the upstream]:newbase:' \
                        '*'{-x,--exec}'[run a shell command after each replayed commit]:command:' \
                        '(-X --strategy-option)'{-X,--strategy-option}'[resolve every conflict to one side]:option:(ours theirs)' \
                        '--continue[continue after conflict resolution]' \
                        '--skip[skip the current commit]' \
                        '--abort[abort rebase]' \
                        '--help[show help]'
                    ;;
                revert)
                    _arguments \
                        '--continue[continue after conflict resolution]' \
                        '--abort[abort revert]' \
                        '(-n --no-commit)'{-n,--no-commit}'[stage the reverted tree without creating a commit]' \
                        '(-m --mainline)'{-m,--mainline}'[select the mainline parent of a merge commit]:parent-number:' \
                        '(-X --strategy-option)'{-X,--strategy-option}'[resolve every conflict to one side]:option:(ours theirs)' \
                        '--format[output format]:format:(default json)' \
                        '--help[show help]'
                    ;;
                merge)
                    _arguments \
                        '--continue[continue an in-progress merge]' \
                        '--abort[abort the in-progress merge]' \
                        '--no-commit[merge but stop before creating the merge commit]' \
                        '(-m --message)'{-m,--message}'[override the merge commit message]:message:' \
                        '(-s --strategy)'{-s,--strategy}'[merge strategy]:strategy:(ort recursive ours)' \
                        '(-X --strategy-option)'{-X,--strategy-option}'[resolve every conflict to one side]:option:(ours theirs)' \
                        '--help[show help]' \
                        '1:branch:'
                    ;;
                cherry-pick)
                    _arguments \
                        '--continue[continue after conflict resolution]' \
                        '--abort[abort the cherry-pick]' \
                        '(-n --no-commit)'{-n,--no-commit}'[apply the change without creating a commit]' \
                        '(-m --mainline)'{-m,--mainline}'[select the mainline parent of a merge commit]:parent-number:' \
                        '(-X --strategy-option)'{-X,--strategy-option}'[resolve every conflict to one side]:option:(ours theirs)' \
                        '--help[show help]' \
                        '1:commit:'
                    ;;
                show)
                    _arguments \
                        '--stat[show a diffstat instead of the full patch]' \
                        '--help[show help]' \
                        '*:object:'
                    ;;
                keygen)
                    _arguments \
                        '--algorithm[signing algorithm]:alg:(ed25519 secp256k1 p256)' \
                        '--force[overwrite an existing key file]' \
                        '--print-pubkey[emit the canonical keyid on stdout]' \
                        '--help[show help]'
                    ;;
                bisect)
                    _values 'bisect subcommand' \
                        'start[begin binary search]' \
                        'good[mark a commit as good]' \
                        'bad[mark a commit as bad]' \
                        'reset[end bisect and restore HEAD]'
                    ;;
                rerere)
                    _values 'rerere subcommand' \
                        'status[list tracked conflicts]' \
                        'diff[show changes from each tracked conflict]' \
                        'forget[drop a recorded resolution]' \
                        'clear[delete every entry]' \
                        'gc[delete old entries]'
                    ;;
                self)
                    if (( CURRENT == 2 )); then
                        _values 'self subcommand' \
                            'update[update this binary from a signed release]'
                    else
                        _arguments \
                            '--version[pin to a release tag]:tag:' \
                            '--check[only report whether an update is available]' \
                            '--allow-downgrade[allow an explicit --version pin to downgrade]' \
                            '--format[output format]:format:(human json)' \
                            '--help[show help]'
                    fi
                    ;;
                gc)
                    _arguments \
                        '(-n --dry-run)'{-n,--dry-run}'[preview without deleting]' \
                        '--grace-secs[keep unreachable objects younger than SECS]:secs:' \
                        '--help[show help]'
                    ;;
                worktree)
                    if (( CURRENT == 2 )); then
                        _values 'worktree subcommand' \
                            'add[create a linked working tree]' \
                            'list[list working trees]' \
                            'remove[remove a linked working tree]' \
                            'prune[delete dead registry entries]' \
                            'move[move a linked working tree]' \
                            'lock[lock a linked working tree]' \
                            'unlock[unlock a linked working tree]' \
                            'repair[repair worktree links]'
                    else
                        case $words[2] in
                            list)
                                _arguments '--porcelain[stable, script-friendly output]' '--help[show help]'
                                ;;
                            remove|move)
                                _arguments '*'{-f,--force}'[override the safety check (twice for a locked tree)]' '--help[show help]' '*:path:_files -/'
                                ;;
                            prune)
                                _arguments '--dry-run[report what would be pruned]' '--help[show help]'
                                ;;
                            lock)
                                _arguments '--reason[why the tree is locked]:reason:' '--help[show help]' '*:path:_files -/'
                                ;;
                            *)
                                _arguments '--help[show help]' '*:path:_files -/'
                                ;;
                        esac
                    fi
                    ;;
                stash)
                    _values 'stash subcommand' \
                        'save[stash working-dir changes]' \
                        'push[stash working-dir changes (same as save)]' \
                        'list[list stash entries]' \
                        'pop[apply and remove stash entry]' \
                        'apply[apply stash entry without removing it]' \
                        'drop[remove stash entry]' \
                        'clear[remove all stash entries]' \
                        'show[show diff of stash entry]' \
                        'branch[branch from the stash base and pop it]' \
                        '-u[include non-ignored untracked files]' \
                        '--include-untracked[include non-ignored untracked files]' \
                        '-a[also stash ignored files]' \
                        '--all[also stash ignored files]'
                    ;;
                remote)
                    _values 'remote subcommand' \
                        'add[add a remote]' \
                        'set[alias for add]' \
                        'remove[remove a named remote]' \
                        'rename[rename a named remote]' \
                        'get-url[print a remote URL]' \
                        'set-url[change a remote URL]' \
                        'compact[merge the packs of remote branch chains]'
                    ;;
                grant)
                    _arguments \
                        '--cap[cap]' \
                        '--grantee[grantee]' \
                        '--repo[repo]' \
                        '--all[all]' \
                        '--refs[refs]' \
                        '--audience[audience]' \
                        '--ttl[ttl]' \
                        '--epoch[epoch]' \
                        '--offline[offline]' \
                        '--remote[remote]' \
                        '--store[store]' \
                        '--namespace[namespace]' \
                        '--scheme[scheme]' \
                        '--print-statement[print statement]' \
                        '--statement-file[statement file]' \
                        '--signature[signature]' \
                        '--webauthn-assertion[webauthn assertion]' \
                        '--check[check]' \
                        '--json[json]' \
                        '--prune[prune]' \
                        '--timeout[timeout]' \
                        '--help[show help]' \
                        '1:subcommand:((create:create\ an\ owner-signed\ grant add:verify\ a\ grant\ header\ and\ add\ it\ to\ your\ store list:list\ the\ grants\ in\ your\ store revoke:revoke\ grants\ by\ advancing\ the\ namespace\ epoch))' \
                        '*:argument:_files'
                    ;;
                epoch)
                    _arguments \
                        '--by[by]' \
                        '--namespace[namespace]' \
                        '--audience[audience]' \
                        '--timeout[timeout]' \
                        '--json[json]' \
                        '--scheme[scheme]' \
                        '--print-statement[print statement]' \
                        '--statement-file[statement file]' \
                        '--signature[signature]' \
                        '--webauthn-assertion[webauthn assertion]' \
                        '--help[show help]' \
                        '1:subcommand:((show:show\ the\ epoch\ a\ remote\ stores bump:advance\ the\ epoch,\ revoking\ lower-epoch\ grants))' \
                        '*:argument:_files'
                    ;;
                visibility)
                    _arguments \
                        '--statement[statement]' \
                        '--audience[audience]' \
                        '--timeout[timeout]' \
                        '--scheme[scheme]' \
                        '--print-statement[print statement]' \
                        '--statement-file[statement file]' \
                        '--signature[signature]' \
                        '--webauthn-assertion[webauthn assertion]' \
                        '--help[show help]' \
                        '1:subcommand:((set:set\ a\ repository\ public\ or\ private))' \
                        '*:argument:_files'
                    ;;
                key)
                    _values 'key subcommand' \
                        'generate[generate a new key in the keystore]' \
                        'list[list keystore entries]' \
                        'import[import a key into the keystore]' \
                        'export[export a key from the keystore]' \
                        'delete[delete a key from the keystore]'
                    ;;
                git)
                    _arguments \
                        '--remote-name[bridge state name (export: mirror, import: upstream)]:name:' \
                        '*--ref[full ref name to export]:ref:' \
                        '--no-attest[skip provenance attestations]' \
                        '--algorithm[attestation algorithm]:alg:(ed25519 secp256k1 p256)' \
                        '--signer[attestation signer kind]:kind:(repo-key external keystore)' \
                        '--key[import signing key path]:path:_files' \
                        '--json[machine-readable output]' \
                        '--passthrough[fork mode: re-emit imported objects as original sha1s]' \
                        '--fork-audit[re-derive referenced content during verify]' \
                        '--stdout[print patches to stdout]' \
                        '-o[patch output directory]:dir:_files -/' \
                        '--output-directory[patch output directory]:dir:_files -/' \
                        '--help[show help]' \
                        '1:subcommand:(export import fetch pull verify status format-patch)' \
                        '2:dest:_files -/'
                    ;;
                prove)
                    _arguments \
                        '--chunk[chunk index]:N:' \
                        '--range[byte range OFFSET:LEN]:range:' \
                        '-o[write bundle to file]:file:_files' \
                        '--output[write bundle to file]:file:_files' \
                        '--format[output format]:fmt:(default json)' \
                        '--help[show help]' \
                        '1:revision:' \
                        '2:path:_files'
                    ;;
                trust)
                    case $words[2] in
                        add) _arguments '--kind[key kind]:kind:(ed25519 p256-sec1 secp256k1)' '--force[replace a registered key]' '--trust-roots[trust roots path]:path:_files' ;;
                        list) _arguments '--json[list entries as JSON]' '--trust-roots[trust roots path]:path:_files' ;;
                        remove) _arguments '--yes[confirm removal]' '--trust-roots[trust roots path]:path:_files' ;;
                        *) _values 'operation' add list remove ;;
                    esac
                    ;;
                verify)
                    _arguments \
                        '--full[check all ancestor signatures]' \
                        '--trusted[require a listed signer for the named object]' \
                        '--trust-roots[trust roots path]:path:_files' \
                        '--help[show help]'
                    ;;
                verify-proof)
                    _arguments \
                        '--expect-path[require this authenticated path]:path:' \
                        '--trusted[cross-check signer against trust-roots]' \
                        '--trust-roots[trust-roots TOML]:path:_files' \
                        '--format[output format]:fmt:(default json)' \
                        '--payload-out[write verified payload bytes]:file:_files' \
                        '--help[show help]' \
                        '1:commit-id:' \
                        '2:bundle:_files'
                    ;;
                closure)
                    case $words[2] in
                        export)
                            _arguments \
                                '--history[full ancestry (history mode)]' \
                                '--branch[record the branch of the root]:branch:' \
                                '*--since[leave out what this commit reaches]:revision:' \
                                '-o[output directory]:dir:_files -/' \
                                '--output[output directory]:dir:_files -/' \
                                '--force[overwrite a non-empty directory]' \
                                '--format[output format]:fmt:(default json)' \
                                '--help[show help]' \
                                '1:subcommand:(export verify repair-indexes)' \
                                '2:revision:'
                            ;;
                        repair-indexes)
                            _arguments \
                                '--help[show help]' \
                                '1:subcommand:(export verify repair-indexes)'
                            ;;
                        verify)
                            _arguments \
                                '--from[closure directory]:dir:_files -/' \
                                '--history[history vs snapshot mode (local store)]' \
                                '--show-unreferenced[show unreferenced objects (local mode)]' \
                                '--format[output format]:fmt:(default json)' \
                                '--help[show help]' \
                                '1:subcommand:(export verify repair-indexes)' \
                                '2:commit-id:'
                            ;;
                        *)
                            _values 'closure subcommand' \
                                'export[export a commit object-set closure]' \
                                'verify[verify a commit object-set closure]' \
                                'repair-indexes[rebuild damaged local pack indexes from verified packs]'
                            ;;
                    esac
                    ;;
                attest)
                    _arguments \
                        '--commit[commit hash]:hash:' \
                        '--algorithm[signing algorithm]:alg:' \
                        '--signer[signer kind]:kind:' \
                        '--predicate-type[predicate type URI]:uri:' \
                        '--predicate-file[predicate file path]:_files' \
                        '*--additional-signer[additional signer spec]:spec:' \
                        '*--external-signer-arg[arg for the external signer (repeatable; replaces config)]:arg:' \
                        '--help[show help]'
                    ;;
                verify-attest)
                    _arguments \
                        '--commit[commit hash]:hash:' \
                        '--trust-roots[trust roots path]:_files' \
                        '--predicate-type[require an exact predicate type]:URI:' \
                        '--format[output format]:fmt:(default json)' \
                        '--algorithm[filter the signature report]:alg:' \
                        '--help[show help]'
                    ;;
            esac
            ;;
    esac
}

_kit "$@"
