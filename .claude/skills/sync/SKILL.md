---
name: sync
description: Sync this fork (Chia-Network/cni-wallet-sdk) with upstream chia-wallet-sdk (xch-dev/chia-wallet-sdk) and bump the fork's version, through a "Merge upstream/main and bump version to X.Y.Z" PR and, once it merges, the GitHub release that publishes the packages. Use when the user asks to sync, merge or catch up with upstream, pull in upstream changes, or cut a new cni-wallet-sdk version, even if they don't say "sync".
---

# Sync with upstream

This repo is a fork of chia-wallet-sdk that publishes the bindings as `cni-wallet-sdk` (npm) and `cni-wallet-sdk-wasm`. Every so often it catches up with upstream in one PR that merges `upstream/main` and bumps the fork's version by one minor version. Once that PR merges, a GitHub release tagged with the new version publishes the packages. Every merge that bumped the version has been released, so a sync isn't finished until its release is out. PRs #53 to #65 are past examples: `gh pr view 63 -R Chia-Network/cni-wallet-sdk` shows the expected description.

`$ARGUMENTS` may give a version (for example `0.44.0`) or a Jira ticket. With no version, bump the minor version (0.42.0 → 0.43.0).

## 1. Remotes and a clean start

```sh
git remote -v
```

`origin` must point to `Chia-Network/cni-wallet-sdk` over SSH or HTTPS and `upstream` must be chia-wallet-sdk. Upstream's canonical home is `xch-dev/chia-wallet-sdk` (`Chia-Network/chia-wallet-sdk` redirects there). If `upstream` is missing, add it:

```sh
git remote add upstream git@github.com:xch-dev/chia-wallet-sdk.git
```

Pass `-R Chia-Network/cni-wallet-sdk` to every `gh` command. The repo has no gh default, and `gh` can otherwise pick the upstream repo.

If resuming a sync after its PR was opened, go straight to step 7 with that PR number and version.

If the working tree has changes, don't throw them away and don't carry them onto the sync branch. Stash only those paths (`git stash push -m "<why>" -- <paths>`) and tell the user at the end.

```sh
git fetch origin && git fetch upstream
git checkout main && git merge --ff-only origin/main
git log --oneline origin/main..upstream/main   # what's coming in
```

If that log is empty there is nothing to sync: stop and say so, unless the user wants only a version bump.

## 2. Find the current version

The fork's version is **not** the workspace version in the root `Cargo.toml`. That one tracks upstream and stays as upstream has it. The fork's version lives in:

- `wasm/Cargo.toml` (`cni-wallet-sdk-wasm`)
- `napi/package.json` and `napi/npm/*/package.json`
- `napi/index.js` (the version check on every platform binding)
- `Cargo.lock` (the `cni-wallet-sdk-wasm` entry)

```sh
grep -m1 '^version' wasm/Cargo.toml
```

Name the branch `judeallred/merge-upstream-<new version>`:

```sh
git checkout -b judeallred/merge-upstream-<new>
```

## 3. Merge upstream

Before merging, record which files differ from upstream at the last sync, so you can check the merge didn't change the set:

```sh
base=$(git merge-base origin/main upstream/main)   # the upstream commit the last sync merged
git diff --name-only "$base" origin/main -- . ':!Cargo.lock' > /tmp/fork-diff-before.txt
git merge upstream/main --no-edit
```

Resolve conflicts the way past syncs did:

- **`.github/workflows/uniffi.yml`, `pyo3.yml` and `dependabot.yml` stay deleted.** Upstream changes to them show up as modify/delete conflicts. Run `git rm` on them. The `pyo3` and `uniffi` jobs stay out of `ci.yml`, whose `Required checks` gate depends only on `rust`, `napi` and `wasm`.
- **Keep the `cni-wallet-sdk` names** in `napi/` (package names, `index.js`), `wasm/` (`cni-wallet-sdk-wasm` crate) and the workflows (for example the `cni-wallet-sdk-wasm` excludes in `rust.yml`). When upstream rewrites `napi/index.js`, take upstream's file and put the fork's names and version back.
- **Workflows:** take upstream's changes but keep the fork's adjustments. GitHub here won't start a workflow that uses some third-party actions (`mlugg/setup-zig` and `taiki-e/install-action` failed in #63). If upstream adds a new third-party action, flag it in the PR, and where it's simple, install the tool another way pinned by hash, as `napi.yml` does for zig. Use `actions/cache` rather than `Swatinem/rust-cache`, as the other jobs do.
- **Anything else** (Rust sources, bindings JSON, tests): take upstream's version. The fork carries no source changes of its own.

Then check that the set of differing files is unchanged:

```sh
git diff --name-only upstream/main -- . ':!Cargo.lock' | diff /tmp/fork-diff-before.txt -
```

The only expected difference is a fork-only file added since the last sync (this skill, `.claude/skills/sync/SKILL.md`, first appears in the 0.43.0 sync). Look into anything else, and mention it in the PR.

Commit the merge with the default message (`git commit --no-edit`).

## 4. Bump the version

Bash, not zsh (zsh doesn't split `$files` or expand the glob the same way):

```sh
bash -c 'sed -i "" "s/<old regex, dots escaped>/<new>/g" wasm/Cargo.toml napi/index.js napi/package.json napi/npm/*/package.json'
cargo update -p cni-wallet-sdk-wasm --offline
git grep -n '<old version>' -- '*.json' '*.toml' '*.js' ':!**/package-lock.json' ':!**/pnpm-lock.yaml'   # should print nothing
```

The bump should touch exactly 10 files: `Cargo.lock`, `napi/index.js`, `napi/package.json`, six `napi/npm/*/package.json` and `wasm/Cargo.toml`. Commit them as `Bump version to <new>`.

## 5. Check

```sh
cargo check --workspace --all-features
cargo check -p cni-wallet-sdk-wasm --target wasm32-unknown-unknown
```

These take several minutes from a cold cache, so run them in the background. If the merge brought in binding changes, also build and run the Node tests (`cd napi && pnpm install && pnpm build && pnpm test`) and give the pass count in the PR. Report failures as they are; don't call the sync done while a check fails.

## 6. Open the PR

Ask before pushing if the user hasn't already asked for the PR. Then:

```sh
git push -u origin HEAD
gh pr create -R Chia-Network/cni-wallet-sdk --base main --title "Merge upstream/main and bump version to <new>" --body-file <file>
```

Follow the layout of earlier sync PRs:

1. `Catches up with upstream chia-wallet-sdk (xch-dev/chia-wallet-sdk@<short sha of upstream/main>) and bumps the version from <old> to <new>.` Add the reason and Jira ticket if the user gave one.
2. **Upstream changes:** one bullet per upstream PR, from `git log --oneline $base..upstream/main`, written as `<title> (xch-dev/chia-wallet-sdk#<n>)`. Group small CI, dependency, review-skill and version-bump PRs into one bullet each.
3. **Breaking changes in the JS bindings**, if any: check the `napi/index.d.ts` diff for changed or removed signatures. New exports aren't breaking.
4. **Fork-specific resolutions:** what you did with the deleted workflows and fork names, whether the set of files that differ from upstream changed, and anything new marked **New, please review:**.
5. **Testing:** the commands you ran and their results.
6. End with the Claude Code attribution line.

If the PR's Socket or other checks fail on dependencies that came from upstream, say so in the PR rather than changing the dependencies.

If the t3-code `link_pull_request` tool is available, link the PR. Report the PR URL, the version, and anything stashed or left for the user. Also say that the release (step 7) is still to come.

## 7. Release once the PR merges

The sync isn't done until the new version is published. Pushing a tag runs `napi.yml`, `wasm.yml` and `rust.yml`, which publish `cni-wallet-sdk` to npm, publish `cni-wallet-sdk-wasm`, and run the Rust release job. Each sync release so far (0.35.0 to 0.43.0) is a GitHub release on `main` with GitHub's generated notes, made by hand within about a day of the merge.

Publishing is public and can't really be taken back, so **ask the user before creating the release**, even if they asked for the sync. If the PR hasn't merged yet, say that the release still needs doing once it does, rather than dropping the step.

When the user says to go ahead, run `gh pr view <n> -R Chia-Network/cni-wallet-sdk --json state,baseRefName,mergeCommit`. Stop unless the PR is `MERGED` into `main`. Set `$sha` to its full `mergeCommit.oid`. Set `$version` to the bare version from the sync PR (e.g. `0.43.0`, no `v`).

```sh
git fetch origin main && git merge-base --is-ancestor "$sha" origin/main
git grep -E '^  "version":' "$sha" -- napi/package.json 'napi/npm/*/package.json'
git show "${sha}:wasm/Cargo.toml" | grep '^version ='
```

Stop if the ancestry check fails or any version is missing or differs from `$version`. Expect the Node package, all six platform packages and the WASM crate. Check the merge commit even if `main` has advanced.

```sh
git ls-remote origin "refs/tags/$version" "refs/tags/$version^{}"
gh release view "$version" -R Chia-Network/cni-wallet-sdk
```

Only proceed if the tag lookup succeeds with no matches and GitHub confirms the release is absent. On lookup errors, stop. If either exists, report its state and check the runs and packages below without creating or moving a tag. If the tag resolves to a different commit (use the peeled `^{}` line for annotated tags), stop and flag the mismatch. An existing tag overrides `--target`.

```sh
gh release create "$version" -R Chia-Network/cni-wallet-sdk --target "$sha" --title "$version" --generate-notes
```

Repeat the `git ls-remote` check and stop if the remote tag is missing or resolves to a different commit. Watch the Node.js, WASM and Rust tag pushes and verify both npm packages at that exact version:

```sh
gh run list -R Chia-Network/cni-wallet-sdk --branch "$version" --event push --commit "$sha"
npm view "cni-wallet-sdk@$version" version
npm view "cni-wallet-sdk-wasm@$version" version
```

Report the release URL, all three run results and both package versions. Treat missing runs or packages as incomplete. For failures include the relevant output from `gh run view <id> -R Chia-Network/cni-wallet-sdk --log-failed`. Don't retry publishing or retag on your own.
