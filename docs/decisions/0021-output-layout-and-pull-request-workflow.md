# 0021. Output layout, test fixtures and the pull request workflow

- Status: Accepted
- Date: 2026-12-20

## Context

M5 ends the pipeline: "URL in → PR with rule, tests, conversions, score table". The
README names the files (`rules/<tactic>/<title_slug>.yml`, `tests/<id>/positive.json`,
`negative.json`, `reports/<id>.md`) and `forge run --url <report> --pr` using the `gh`
CLI, but not what the test files hold, where the PR is opened or how failures behave.

## Decision

**Command.** `forge run SOURCE` takes the report as a positional argument (URL or file),
like `forge extract`, instead of the README's `--url` option. `--out` is the output
directory (default `detections/`), `--target` limits the conversions, `--pr` opens the
pull request.

**Which rules.** One rule per extracted TTP whose log source has a field dictionary.
The labelled dataset of a TTP is the first manifest entry with the same technique ID
whose table is the one the rule's log source runs on (found by compiling a probe rule
with the executor's own pipelines, so the two cannot disagree). With a dataset the rule
gets dynamic repair on dev and a held-out score; without one it is emitted untested and
the report says so. Only rules that pass static validation are written. TTPs without a
rule are listed with the reason in the summary.

**Test fixtures.** `positive.json` holds up to five malicious events of the dataset the
rule matches; `negative.json` up to five benign events it does not match, from the same
dataset first (background recorded with the attack), then the table's other datasets.
They are regression fixtures of the rule as emitted, so they never contain an event
whose outcome disagrees with the rule; missed events show up in the scores instead.
Each file is a JSON object (`rule_id`, `dataset`, `expect`, `note`, `events`) with the
stored raw events; events over 32 KiB are skipped.

**Never overwrite.** A rule file name that exists on disk, or twice in a run, gets the
first eight characters of the rule id appended. Path parts are reduced to
`[a-z0-9_-]`, so text from a report or model cannot leave the output directory.

**Untrusted text in Markdown.** Titles, evidence quotes, behaviours and backend
messages are escaped for Markdown; rules and queries go in code fences longer than any
backtick run inside them.

**Pull request.** In the git repository that contains `--out`: checks first (git and
gh installed, inside a work tree, nothing staged, `gh auth status`), before any model
call; then `git switch -c forge/<source>-<time>`, `git add` of exactly the written
files, commit, `git push -u origin <branch>` and `gh pr create` with the run summary as
the body on stdin, against the repository's default branch. Nothing is force-pushed or
pushed to an existing branch. The work tree stays on the new branch; a failure after
the branch exists says so.

## Consequences

- The PR is the human review step the README's non-goals require; the score table makes
  untested rules visible instead of hiding them.
- Pointing `--out` into the sigma-forge repository itself would open the PR there; a
  separate detection repository is the intended target.
- `--base` is not offered: `gh pr create` already targets the default branch, and the
  PR's base can be changed in GitHub.
- A run's held-out scores are not benchmark numbers: unlike `forge bench detection`,
  `forge run` does not hide the dataset's SigmaHQ reference rule from the examples.
