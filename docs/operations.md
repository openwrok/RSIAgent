# Operations

## Toolchain

CI and every working environment use the same versions.

| Tool | Version | Check |
|---|---|---|
| Python | 3.12 | `python3 --version` |
| Node | 26.10.0 | `node --version` |
| Rust | 1.98.1 (pinned in `rust-toolchain.toml`) | `rustc --version` |
| `ssh-keygen` | OpenSSH | `command -v ssh-keygen` |
| `gh` | GitHub CLI | `gh --version` |

## Clones carry full history and tags

Every clone used for implementation or verification holds the full history and all tags. Shallow clones are not allowed: ancestry checks do not hold on them.

Check. The first command must print `false`. The second lists the tags on the remote, and the third must include all of them.

```sh
git rev-parse --is-shallow-repository
git ls-remote --tags origin
git tag --list
```

Fix. When the first command above printed `true`:

```sh
git fetch --unshallow --tags origin
```

Otherwise:

```sh
git fetch --tags origin
```

Do not clone with `--depth`, `--shallow-since`, `--shallow-exclude` or `--no-tags`.

## Signing (A0A-13)

The owner holds the only signing key. It never enters this repository, CI, a cloud machine or an AI tool session.

What the first signed commit publishes is permanent and public: the signer's name, the authorizing party, the authorized account, the excerpt and the commit email. They cannot be removed later without breaking the registry history. A handle is acceptable instead of a legal name.

### First-time setup (owner, one sitting, on the owner's own computer)

Needs `git` 2.35 or newer, OpenSSH 8.9 or newer (for `ssh-keygen`) and Python 3.12. On macOS, Python 3.12 comes from the installer on python.org or from Homebrew (`brew install python@3.12`). Run everything from a full clone, in one shell. Check the tools first; the last command must print `Python 3.12.x`:

```sh
git --version
ssh -V
command -v python3.12 && python3.12 --version
```

Where `git` shows its output in a pager, press `q` to leave it.

Before you start, get from the integrator, through a channel other than the repository, the full commit id that the branch must be at.

#### 1. Generate the key

Type a passphrase when asked; do not leave it empty. The last command prints the fingerprint (`SHA256:...`); note it down.

```sh
mkdir -p ~/.ssh && chmod 700 ~/.ssh
ssh-keygen -t ed25519 -a 100 -f ~/.ssh/rsiagent_signing -C rsiagent-signing
ssh-keygen -l -f ~/.ssh/rsiagent_signing.pub
```

#### 2. Back it up offline

Use removable media that is then unplugged and stored. The key file is encrypted with the passphrase; keep the passphrase somewhere else. Replace `NAME` with the name of the drive (macOS mounts it under `/Volumes`). The last command reads the backed-up private key itself: it asks for the passphrase and must print the fingerprint from step 1.

```sh
BACKUP="/Volumes/NAME"
cp ~/.ssh/rsiagent_signing ~/.ssh/rsiagent_signing.pub "$BACKUP"/
ssh-keygen -y -f "$BACKUP"/rsiagent_signing | ssh-keygen -l -f -
```

A FAT or exFAT drive does not keep file permissions, and `ssh-keygen` refuses a key that others can read. If it does, test a private copy instead, and after any restore run `chmod 600 ~/.ssh/rsiagent_signing`:

```sh
COPY="$(mktemp -d)"
cp "$BACKUP"/rsiagent_signing "$COPY"/ && chmod 600 "$COPY"/rsiagent_signing
ssh-keygen -y -f "$COPY"/rsiagent_signing | ssh-keygen -l -f -
rm -r "$COPY"
```

#### 3. Fetch the branch

`git rev-parse --is-shallow-repository` must print `false`, `git rev-parse HEAD` must print the commit id the integrator gave you, `git status` must be clean, and the dry run at the end must succeed, which shows that git can sign in to push. Otherwise stop.

```sh
BRANCH=w7/a0a-13-signer-anchor
git fetch --tags origin
git switch "$BRANCH"
git merge --ff-only "origin/$BRANCH"
git rev-parse --is-shallow-repository
git rev-parse HEAD
git status
git push --dry-run origin "HEAD:$BRANCH"
```

#### 4. Write the registry and pin the key

Only the `.pub` file is given to the script.

```sh
python3.12 scripts/signer_root.py write --public-key ~/.ssh/rsiagent_signing.pub --name "YOUR NAME OR HANDLE"
```

#### 5. Write the authorization file

Create `governance/phase2-authorization.md` with the layout below, filled in from the written authorization, in a plain-text editor (for example `nano governance/phase2-authorization.md`). Replace every `<...>`. The original evidence stays outside the repository; only its SHA-256 is recorded (`shasum -a 256 FILE` on macOS, `sha256sum FILE` on Linux).

```markdown
# Phase 2 authorization

- Authorizing party: <name or handle of the authorizing party>
- Authorized party (GitHub account): <account>
- Date: <YYYY-MM-DD>
- Form: <e.g. email, signed letter>
- Evidence SHA-256: <64 lowercase hex characters>

## Scope (excerpt from the original)

> <excerpt, copied from the original>
```

#### 6. Look at what you are about to sign, then commit

```sh
git add governance/signers.toml governance/phase2-authorization.md scripts/signer_registry.py
git status
git diff --cached
```

Exactly these three files are staged, and the diff must show only this (press `q` to leave the pager):

- `scripts/signer_registry.py`: one line changes, from `ROOT_FINGERPRINT = ""` to the fingerprint from step 1;
- `governance/signers.toml`: a new file, one entry, whose `fingerprint_sha256` is the fingerprint from step 1;
- `governance/phase2-authorization.md`: your authorization file.

Then make one signed commit. The `-c` options apply to this command only; your global git config is not changed. A GitHub `noreply` address is a good choice for the email.

```sh
git -c user.name="YOUR NAME OR HANDLE" -c user.email="YOUR EMAIL" \
    -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c user.signingkey="$HOME/.ssh/rsiagent_signing" \
    commit -S -m "A0A-13: signer root and phase 2 authorization"
```

#### 7. Run the self-check

It must end with `self-check passed` and the fingerprint from step 1. If it refuses, do not push.

```sh
python3.12 scripts/signer_root.py self-check
```

If it refuses, do one of these:

- fix the file it names, `git add` it, and repeat the commit of step 6 with the same `-c` options plus `--amend`;
- or start again from step 4: copy the authorization file somewhere outside the repository, then `git reset --hard "origin/$BRANCH"` (this discards your commit).

#### 8. Push

```sh
git push origin "HEAD:$BRANCH"
```

If the push is rejected, do not pull, merge or rebase. Stop and ask the integrator.

#### 9. Report, and check after the merge

Send the integrator, through the same separate channel, the commit id and the fingerprint from step 1:

```sh
git rev-parse HEAD
ssh-keygen -l -f ~/.ssh/rsiagent_signing.pub
```

After the pull request is merged, check in your own checkout that `main` pins that fingerprint and no other, and that its signer history holds:

```sh
git fetch origin
git show origin/main:scripts/signer_registry.py | grep '^ROOT_FINGERPRINT'
TIP="$(git rev-parse origin/main)"
python3.12 scripts/signer_registry.py check-history --commit "$TIP" --trusted-tip "$TIP"
```

The second command must print one line, `ROOT_FINGERPRINT = "SHA256:..."`, with the fingerprint from step 1. The last must say that the signer registry history is approved. If either does not, see "When the check after a merge fails". The pin alone is not enough: a squash-merged `main` shows it too.

### Merging signed commits

Before the root pull request is merged, the owner sets the repository up so that the mistakes below cannot happen:

- squash merging and rebase merging are turned off (Settings > General > Pull Requests);
- the `signer-history` check (workflow `Signer history`) is a required check on `main`, and branches must be up to date before merging;
- force pushes to `main` and deleting it are blocked.

The last two are under Settings > Rules > Rulesets, or Settings > Branches. GitHub's menu names may differ slightly.

The check catches mistakes only. A pull request can change what checks it: any pull request that touches `.github/workflows/`, `scripts/signer_history_ci.py` or the pin in `scripts/signer_registry.py` needs a human to read it.

Rules:

- From the moment the integrator gives the commit id of step 3 until the root is merged and checked, nothing else is merged into `main`.
- Once the owner's commit is on the branch, the branch is frozen: no rebase, no force-push, no "update branch".
- Merge a branch that holds a signed commit with a merge commit. Never squash or rebase it: that replaces the signed commit with an unsigned one.
- Right after the merge, run the path check on `main`:

  ```sh
  git fetch --tags origin
  git switch main && git merge --ff-only origin/main
  TIP="$(git rev-parse HEAD)"
  python3.12 scripts/signer_registry.py check-history --commit "$TIP" --trusted-tip "$TIP"
  ```

- Nothing else is merged until that check has passed.
- After the root or a rotation is merged, an open pull request must merge `main` into its branch before the signer history check passes.

The `Signer history` workflow runs the same check on pull requests, also on the result of merging them, and on pushes to `main`.

#### When the check after a merge fails

No later commit repairs it; `main` has to go back to the commit before the merge, at once.

1. The owner, as repository administrator, lifts the rule that blocks force pushes to `main`.
2. The owner runs the commands below. `BAD` is the failed merge and `GOOD` its first parent. The log line must show what `main` was before the merge; if it does not (a rebase merge adds several commits), set `GOOD` to that commit instead. The push is refused if `main` has moved in the meantime.

   ```sh
   git fetch origin
   BAD="$(git rev-parse origin/main)"
   GOOD="$(git rev-parse "$BAD^1")"
   git log --oneline -1 "$GOOD"
   git push --force-with-lease=main:"$BAD" origin "$GOOD":main
   ```

3. The owner restores the rule at once.
4. Fix the cause (for example the merge method), then merge the same branch again, through a new pull request if the old one shows as merged. The owner's commit is untouched and needs no new signature.

### Rotation, loss and leak

- A registry change only appends entries and adds `revoked_at_utc` (or moves it earlier). It never alters, reorders or removes an entry, and the file is never deleted.
- Rotation: in one commit, revoke the old entry and append the new one; sign it with the old key. Cut that branch from the current `main`, and merge nothing into `main` with the old key afterwards.
- A revoked key stays good only for commits that the rotation commit descends from. Anything else signed with it is refused once the rotation is merged, including commits that reached `main` after the rotation commit was made.
- Loss (no usable backup): the old key cannot sign its successor. Recovery needs an owner ruling and a change to the verifier; a new pinned constant alone does not do it.
- Leak: rotate at once, with `revoked_at_utc` no later than the leak. A tag newly made with the leaked key, with a backdated time, on a commit that the rotation commit descends from, still verifies; to close that, move `revoked_at_utc` to just after the key's `valid_from_utc` and sign the affected objects again. Record an ER.
- Whoever holds a leaked key and gets a commit merged, even on a side branch of a merge, can make everything signed with that key unverifiable. This does not reach signatures made with another key. Read what you merge after a leak, side branches included.
- A tag signed again with a newer key must point at a commit whose registry already lists that key.

### Verifying

A tag is verified under its own name: the signed tag object must carry the name of the ref.

Acceptance runs `main`'s copy of the verifier, never the copy in the branch under test, and passes the current full commit id of canonical `main`, obtained independently of that branch. In the commands, `origin` must be the canonical repository.

```sh
git fetch --tags origin
TIP="$(git rev-parse origin/main)"
git worktree add --detach ../rsiagent-main "$TIP"
python3.12 ../rsiagent-main/scripts/verify_v101_release.py --repo-root . --trusted-tip "$TIP" --phase tag
python3.12 ../rsiagent-main/scripts/validate_budget_authorization.py --repo-root . --verify-git-commit --trusted-tip "$TIP"
git worktree remove ../rsiagent-main
```
