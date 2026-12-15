---
name: send-pr
description: Prepare, validate, and send or update a fastcrypto pull request with full due diligence
---

Prepare and send (or update) a pull request. Follow every step below in order.
If a step fails trivially (a lint warning, a formatting change, a test assertion message), fix it
and continue. If a failure is non-trivial (a failing test whose cause is unclear, a design
question), STOP and report it.

## Step 0 — Base branch and commit authorship

Determine the base branch. If a PR already exists (`gh pr view`), use its base branch. Otherwise
use `main`, unless the branch was clearly created from another feature branch. Store it as
`$BASE`. Fetch it and use `origin/$BASE` in every later step.

Check that the author and committer of every commit on the branch match the configured identity:

```bash
git config user.name; git config user.email
git log origin/$BASE..HEAD --format='%an%n%ae%n%cn%n%ce' | sort -u
```

If a commit differs, fix it with `git rebase -x 'git commit --amend --no-edit --reset-author'`.
Do not use interactive rebase.

## Step 1 — Feature branch

If the current branch is `main`, create a branch named `<prefix>/<short-description>`, where
`<prefix>` is the prefix of the author's other branches (`git branch -r --sort=-committerdate`), or
`git config github.user` if there are none. Never commit to `main`.

## Step 2 — Commit

Stage and commit all changes except throwaway notes (an implementation plan, a debugging
scratchpad), log files and fuzz artifacts (`fuzz/artifacts/`, `fuzz/corpus/`). Documentation that is
part of the change is committed.

Use one commit with a concise single-line message in the style of `git log --oneline`. An area
prefix such as `[pq]` or `[zklogin]` is optional. Do not add `Co-Authored-By` lines. Later steps
amend this commit.

## Step 3 — Rebase

Rebase onto `origin/$BASE`. Resolve mechanical conflicts (imports, adjacent additions, lockfile
entries) yourself. Stop if a conflict involves contradictory logic.

## Step 4 — Self-review

Read `git diff origin/$BASE...HEAD` in full and check it against the rules in `CLAUDE.md`.

Pause and alert the author for any of these:
- a panic, `unwrap`, `expect`, slice index, `assert!` or unchecked arithmetic reachable from bytes an
  adversary chooses
- a change to which inputs decode, which signatures verify, or the bytes a serde format writes,
  that the author has not stated as intended
- a second accepted encoding of a key, signature or proof
- secret data that reaches formatted output, is copied without `copy_key`, is not zeroized, or
  drives a branch or a memory index
- a module that moves out from behind `experimental`
- a new dependency

Fix these yourself:
- leftover debug output (`dbg!`, `println!`) and any AI signature in code or comments
- `todo!()`, `unimplemented!()` and `FIXME` markers
- dead code and commented-out code introduced by the branch
- accidental reverts of upstream changes
- prose that breaks the rules in `CLAUDE.md`

Stage the fixes. If something looks intentional but questionable, tell the author and continue.

### AI review gate

Skip this gate if every changed file is prose: Markdown, plain text or a skill under
`.claude/skills/`. Comment-only edits in source files count as code changes.

Otherwise the diff goes through two review phases before it is pushed. Run every review against
`origin/$BASE`.

1. Iterate with `/code-review high` on the full diff. Resolve its findings with the author, and run
   it again after each round of fixes. Stop when a run returns no finding that the author accepts.
2. Run `/code-review max` once on the final diff. Resolve its findings with the author. If the
   accepted fixes are small and limited to the findings, they need no further review. If they
   change the design or add code paths, go back to phase 1.

The review must run on one of these models, identified by model ID:

```
claude-opus-5-5
```

If the review would run on another model, or does not complete, or caps its findings (such as
`--max-findings`), STOP and report. Do not write the review tag without a completed final review.

Triage the findings:
- Trivial findings (a local rename, a small simplification) inside the hunks of this diff, that do
  not touch a public identifier or a serialized format: fix them and stage the fix. Dismiss a
  trivial finding that conflicts with `CLAUDE.md`.
- Everything else, including every finding from the alert list above and any finding you cannot
  confidently dismiss as a false positive: STOP. Do not push. Report each finding to the author and
  wait until the author has decided each one: a false positive, an explicit deferral, or a fix.
  Apply the approved fixes and stage them.

Do not post the findings or their resolution to the PR. Step 11 records the review with a tag.

If the final review already ran in this session on the current changes, and only fixes for its own
findings changed since, do not run it again. When updating an existing PR with new commits, run
both phases again.

## Step 5 — Tests

Find the crates the branch changes and run, for each:

```bash
cargo nextest run --all-features -p <crate>
cargo test --doc --all-features -p <crate>
```

Changes to `fastcrypto` affect every other crate, so run the whole workspace in that case
(`cargo nextest run --all-features -E 'not test(zk_login_e2e)'`).

If the branch changes a fuzz target, `fuzz/Cargo.toml`, or code that a fuzz target exercises, run
from `fuzz/`:

```bash
cargo +nightly fuzz build --no-cfg-fuzzing
cargo +nightly fuzz run --no-cfg-fuzzing <target> -- -max_total_time=60
```

for each affected target. If `cargo-fuzz` is not installed, tell the author and continue: CI builds
every target and runs each for 30 seconds. Delete any `fuzz/artifacts/` the runs leave behind, after reporting a
crash to the author.

Fix trivial failures and stage the fixes. Stop and report non-trivial failures.

## Step 6 — Lints and CI checks

Run each of these and repeat until clean. Stage the fixes.

```bash
cargo xclippy -D warnings
cargo fmt --all
cargo build --benches --features experimental,copy_key
scripts/license_check.sh
typos
```

Also run these when they apply:
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features` if doc comments or
  public items changed.
- `cargo deny --all-features check advisories bans licenses sources` if a `Cargo.toml` or
  `Cargo.lock` changed.

If `typos` or `cargo deny` is not installed, say so and continue. CI runs both.

## Step 7 — Amend

Amend all staged changes into the branch commit with `git commit --amend --no-edit`. History stays
one commit: no separate commits for formatting, clippy fixes or the lockfile.

## Step 8 — Remove AI attribution

Check every commit on the branch for `Co-Authored-By` lines that mention Claude or Anthropic
(case-insensitive) and for footers such as `Generated with Claude Code`. Remove them with
`git rebase -x` and `git commit --amend`. Do not use interactive rebase.

## Step 9 — Push

Push with `git push -u origin HEAD`. Never push to `main`. After a rebase, use
`git push --force-with-lease`.

## Step 10 — Open or update the PR

- If a PR is open: fetch its body with `gh pr view --json body`, replace or append only the review
  tag from Step 11, and write it back with `gh pr edit --body`. Print the PR URL.
- If no PR exists: open one as a draft with `gh pr create --draft`, with a title and body that
  follow Step 11. Print the PR URL.

## Step 11 — Write the PR description

### Title

One line that states the effect of the change, in the style of `git log --oneline`. It matches the
commit message.

### Body

Write the minimum that lets a reviewer read the diff with the right context. A single sentence is
often enough.

1. **Why**: the motivation or the bug. Almost always include it, because the diff cannot show it.
   Link the issue or the PR it follows up.
2. **What**: include it only when the diff is large or not obvious, and then as a short
   description of the mechanics.
3. **Behavior**: state every intended change to which inputs decode, which signatures verify, or
   the bytes a serde format writes. Sui and Hashi reviewers read this part first. Omit it when
   nothing changes.
4. **New dependencies**: name each one and say why it is needed. Omit it when there are none.

Then a `## Tests` section:
- Name the behavior that new tests cover: known-answer vectors, Wycheproof suites, proptests and the
  implementation they compare with, fuzz targets and how long they ran.
- Give the steps of any manual check that a reviewer could repeat.
- If existing tests cover the change, say so in one line.
- Do not list the CI checks (tests pass, clippy, fmt). Every PR passes them.
- End the section with the review tag, unless Step 4 skipped the gate:

```
[🤖🔍 ai-review: /code-review max <model> <sha>]
```

`<model>` is the model ID that ran the final review, without a provider prefix. `<sha>` is the full
hash of the head commit pushed in Step 9. If commits are added later, review them with both phases
of Step 4 and update the tag.

Never:
- list the files, modules or functions that the diff touches
- narrate the change step by step
- use filler adjectives such as "comprehensive" or "robust"
- assert that the code is correct or follows best practices
- add an AI attribution footer
