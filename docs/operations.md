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

Check:

```sh
git rev-parse --is-shallow-repository   # must print: false
git ls-remote --tags origin             # tags on the remote
git tag --list                          # must include all of them
```

Fix:

```sh
git fetch --unshallow --tags origin     # only when the check above printed: true
git fetch --tags origin                 # otherwise
```

Do not clone with `--depth`, `--shallow-since`, `--shallow-exclude` or `--no-tags`.

## Signing (A0A-13)

The owner holds the only signing key. It never enters this repository, CI, a cloud machine or an AI tool session.

What the first signed commit publishes is permanent and public: the signer's name, the authorizing party, the authorized account, the excerpt and the commit email. They cannot be removed later without breaking the registry history. A handle is acceptable instead of a legal name.

### First-time setup (owner, one sitting, on the owner's own computer)

Needs `git` 2.34 or newer, `ssh-keygen` and Python 3.12. Run everything from a full clone, in one shell. Check for Python first; this must print `Python 3.12.x`:

```sh
command -v python3.12 && python3.12 --version
```

Before you start, get from the integrator, through a channel other than the repository, the full commit id that the branch must be at.

#### 1. Generate the key

Type a passphrase when asked; do not leave it empty.

```sh
mkdir -p ~/.ssh && chmod 700 ~/.ssh
ssh-keygen -t ed25519 -a 100 -f ~/.ssh/rsiagent_signing -C rsiagent-signing
ssh-keygen -l -f ~/.ssh/rsiagent_signing.pub      # note the SHA256:... fingerprint
```

#### 2. Back it up offline

Use removable media that is then unplugged and stored. The key file is encrypted with the passphrase; keep the passphrase somewhere else. The second command reads the backed-up private key itself: it asks for the passphrase and must print the fingerprint from step 1.

```sh
BACKUP=/path/to/offline/media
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

`git rev-parse HEAD` must print the commit id the integrator gave you, and `git status` must be clean. Otherwise stop.

```sh
BRANCH=w7/a0a-13-signer-anchor
git fetch --tags origin
git switch "$BRANCH"
git merge --ff-only "origin/$BRANCH"
git rev-parse --is-shallow-repository             # must print: false
git rev-parse HEAD
git status
```

#### 4. Write the registry and pin the key

Only the `.pub` file is given to the script.

```sh
python3.12 scripts/signer_root.py write --public-key ~/.ssh/rsiagent_signing.pub --name "YOUR NAME OR HANDLE"
```

#### 5. Write the authorization file

Create `governance/phase2-authorization.md` with the layout below, filled in from the written authorization. Replace every `<...>`. The original evidence stays outside the repository; only its SHA-256 is recorded (`shasum -a 256 FILE` on macOS, `sha256sum FILE` on Linux).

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
git status                                        # exactly these three files are staged
git diff --cached
```

The diff must show only this:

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

### Merging signed commits

- Once the owner's commit is on the branch, the branch is frozen: no rebase, no force-push, no "update branch".
- Merge a branch that holds a signed commit with a merge commit. Never squash or rebase it: that replaces the signed commit with an unsigned one.
- Right after the merge, run the path check on `main`:

  ```sh
  git fetch --tags origin
  git switch main && git merge --ff-only origin/main
  TIP="$(git rev-parse HEAD)"
  python3.12 scripts/signer_registry.py check-history --commit "$TIP" --trusted-tip "$TIP"
  ```

  If it fails, the owner resets `main` to the commit before the merge at once. No later commit repairs it.
- After the root or a rotation is merged, an open pull request must merge `main` into its branch before the signer history check passes.

The `Signer history` workflow runs the same check on pull requests and pushes to `main`.

### Rotation, loss and leak

- A registry change only appends entries and adds `revoked_at_utc` (or moves it earlier). It never alters, reorders or removes an entry, and the file is never deleted.
- Rotation: in one commit, revoke the old entry and append the new one; sign it with the old key. Cut that branch from the current `main`, and merge nothing into `main` with the old key afterwards.
- A revoked key stays good only for commits that the rotation commit descends from. Anything else signed with it is refused once the rotation is merged, including commits that reached `main` after the rotation commit was made.
- Loss (no usable backup): the old key cannot sign its successor. Recovery needs an owner ruling and a change to the verifier; a new pinned constant alone does not do it.
- Leak: rotate at once, with `revoked_at_utc` no later than the leak. A tag newly made with the leaked key, with a backdated time, on a commit that the rotation commit descends from, still verifies; to close that, move `revoked_at_utc` to just after the key's `valid_from_utc` and sign the affected objects again. Record an ER.
- A tag signed again with a newer key must point at a commit whose registry already lists that key.

### Verifying

A tag is verified under its own name: the signed tag object must carry the name of the ref.

Acceptance runs `main`'s copy of the verifier, never the copy in the branch under test, and passes the current full commit id of canonical `main`, obtained independently of that branch:

```sh
git fetch --tags origin                           # origin is the canonical repository
TIP="$(git rev-parse origin/main)"
git worktree add --detach ../rsiagent-main "$TIP"
python3.12 ../rsiagent-main/scripts/verify_v101_release.py --repo-root . --trusted-tip "$TIP" --phase tag
python3.12 ../rsiagent-main/scripts/validate_budget_authorization.py --repo-root . --verify-git-commit --trusted-tip "$TIP"
git worktree remove ../rsiagent-main
```
