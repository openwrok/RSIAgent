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

### First-time setup (owner, one sitting, on the owner's own computer)

Needs `git` 2.34 or newer, `ssh-keygen` and Python 3.12. Run everything from a full clone, in one shell.

1. Generate the key. Type a passphrase when asked; do not leave it empty.

   ```sh
   ssh-keygen -t ed25519 -a 100 -f ~/.ssh/rsiagent_signing -C rsiagent-signing
   ssh-keygen -l -f ~/.ssh/rsiagent_signing.pub      # note the SHA256:... fingerprint
   ```

2. Back it up offline (removable media that is then unplugged and stored). The key file is encrypted with the passphrase; keep the passphrase somewhere else.

   ```sh
   BACKUP=/path/to/offline/media
   cp ~/.ssh/rsiagent_signing ~/.ssh/rsiagent_signing.pub "$BACKUP"/
   ssh-keygen -l -f "$BACKUP"/rsiagent_signing.pub   # must show the same fingerprint
   ```

3. Fetch the branch. `git status` must be clean before you go on.

   ```sh
   BRANCH=w7/a0a-13-signer-anchor
   git fetch --tags origin
   git switch "$BRANCH"
   git merge --ff-only "origin/$BRANCH"
   git rev-parse --is-shallow-repository             # must print: false
   git status
   ```

4. Write the registry and pin the key. Only the `.pub` file is given to the script.

   ```sh
   python3.12 scripts/signer_root.py write --public-key ~/.ssh/rsiagent_signing.pub --name "YOUR NAME"
   ```

5. Create `governance/phase2-authorization.md` with the layout below, filled in from the written authorization. Replace every `<...>`. The original evidence stays outside the repository; only its SHA-256 is recorded (`shasum -a 256 FILE` on macOS, `sha256sum FILE` on Linux).

   ```markdown
   # Phase 2 authorization

   - Authorizing party: <name of the authorizing party>
   - Authorized party (GitHub account): <account>
   - Date: <YYYY-MM-DD>
   - Form: <e.g. email, signed letter>
   - Evidence SHA-256: <64 lowercase hex characters>

   ## Scope (excerpt from the original)

   > <excerpt, copied from the original>
   ```

6. Make one signed commit of exactly three files. The `-c` options apply to this command only; your global git config is not changed. The commit email becomes public, so a GitHub `noreply` address is a good choice.

   ```sh
   git add governance/signers.toml governance/phase2-authorization.md scripts/signer_registry.py
   git status                                        # exactly these three files are staged
   git -c user.name="YOUR NAME" -c user.email="YOUR EMAIL" \
       -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen -c user.signingkey="$HOME/.ssh/rsiagent_signing" \
       commit -S -m "A0A-13: signer root and phase 2 authorization"
   ```

7. Run the self-check. It must end with `self-check passed` and the fingerprint from step 1. If it refuses, do not push.

   ```sh
   python3.12 scripts/signer_root.py self-check
   ```

8. Push.

   ```sh
   git push origin "HEAD:$BRANCH"
   ```

### Merging signed commits

Merge a branch that holds a signed commit with a merge commit. Never squash or rebase it: that replaces the signed commit with an unsigned one, and a registry change that reaches `main` unsigned makes every later verification fail.

### Rotation, loss and leak

- A registry change only appends entries and adds `revoked_at_utc` (or moves it earlier). It never alters, reorders or removes an entry, and the file is never deleted.
- Rotation: in one commit, revoke the old entry and append the new one; sign it with the old key.
- Loss (no usable backup): the old key cannot sign its successor, and the registry history offers no way around that. Recovery needs a new owner ruling.
- Leak: rotate at once, with `revoked_at_utc` no later than the leak. A revoked key still verifies commits that were already in history when `main` recorded the revocation, dated before it. A tag newly made on such a commit with a backdated time also verifies; to close that, move `revoked_at_utc` to just after the key's `valid_from_utc` and sign the affected objects again. Record an ER.
- A tag signed again with a newer key must point at a commit whose registry already lists that key.

### Verifying

Acceptance runs `main`'s copy of the verifier, never the copy in the branch under test, and passes the current full commit id of canonical `main`, obtained independently of that branch:

```sh
git fetch --tags origin                           # origin is the canonical repository
TIP="$(git rev-parse origin/main)"
git worktree add --detach ../rsiagent-main "$TIP"
python3 ../rsiagent-main/scripts/verify_v101_release.py --repo-root . --trusted-tip "$TIP" --phase tag
python3 ../rsiagent-main/scripts/validate_budget_authorization.py --repo-root . --verify-git-commit --trusted-tip "$TIP"
git worktree remove ../rsiagent-main
```
