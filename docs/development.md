# Development

Read `AGENTS.md` in the repository root first: it defines the prime directives
(patch-free build, verify before use, docs as a deliverable), the workflow per task and
the Definition of Done. This page is the practical how-to.

## Setup

```bash
uv sync                       # all dependency groups from uv.lock
uv sync --project toolchains/kusto --locked   # KQL sidecar, needed by its integration test
uv run pre-commit install     # run the hooks on every commit
```

## Repository layout (M7)

```text
forge/                 package (see Architecture for the module map)
  cli.py               Typer CLI entry point (`forge`)
  cli_datasets.py      `forge datasets ...` and `forge execute`
  cli_extract.py       `forge attack ...`, `forge extract` and `forge bench extraction`
  cli_generate.py      `forge sigma index`, `forge fields ...`, `forge validate`, `forge generate`
                       and `forge bench generation`
  cli_detection.py     `forge score`, `forge bench reference` and `forge bench detection`
  cli_run.py           `forge convert` and `forge run`
  cli_ui.py            `forge ui`: serves the web UI on 127.0.0.1 (M7)
  flow.py              the `forge run` flow with step events, shared by the CLI and the UI
  ui/                  Streamlit app (app.py, layout only) and its view functions (views.py)
  cli_bench.py         `forge bench ablation|report|prompts` and `forge bench --cached` (M6)
  pipeline.py          one TTP to an emittable rule record (M5)
  proc.py              the one place that runs programs (git, gh, the KQL sidecar)
  convert/             SPL / Lucene / ES|QL conversion and the KQL sidecar client
  output/              rule and run records, test events, Markdown reports, file layout,
                       pull request workflow
  score.py             event-level scorer bound to one dataset split, FN/FP samples
  runs.py              SQLite record of benchmark runs and every attempt
  models.py            TTP, Observable, LogSource and the raw LLM answer shapes
  cli_support.py       exit codes, settings loading, error reporting for commands
  config.py            typed settings
  errors.py            ForgeError base class
  logging_config.py    text / JSON logging
  toolchain.py         pySigma self-check
  llm/                 Ollama client, response cache, smoke check
  datasets/            manifest model and downloader
  execute/             parsers, SQLite event store, pySigma executor, evaluation, dev/held-out
                       split
  ingest/              bounded fetch, HTML/PDF/Markdown conversion, section filter, chunking
  attack/              ATT&CK STIX catalogue, pinned bundle download, technique validators
  rag/                 numpy vector index, the ATT&CK technique retriever and the SigmaHQ
                       example corpus and retriever
  extract/             two-step TTP extractor and its prompt templates (prompts/*.md)
  fields/              field dictionary model, loader, curation helpers, reference page
  validate/            static validator chain: sigma check, fields, logic, ATT&CK tags, IOC lint
  generate/            RuleDraft schema and YAML rendering, generator with the static and
                       dynamic repair loop, dynamic criteria, pruning, prompt templates (prompts/*.md)
  bench/               gold sets, snapshot fetching, metrics, extraction, generation and
                       detection benchmarks, the Sigma-Bench ablation grid, summary and
                       charts, and the promptfoo prompt suite (M6)
toolchains/
  kusto/               isolated pySigma 1.x environment for KQL (pyproject, uv.lock,
                       kql_convert.py; ADR 0020)
bench/
  gold/ttps.yaml       15 reports with their authors' ATT&CK technique IDs (dev/test split)
  generation/tasks.yaml  46 rule generation tasks, one per labelled dataset
  experiments.yaml     the Sigma-Bench grid: models x context variants (M6)
  promptfoo/           prompt regression suite: promptfooconfig.yaml, hooks.py and
                       baseline.json, the recorded run the gate compares with (M6)
  results/             committed benchmark results (JSON) and Sigma-Bench charts (SVG)
field_dictionaries/    one YAML file per supported Sigma log source, with its sources
datasets/
  manifest.yaml        the 46 labelled datasets (data itself is never committed)
  crosscheck.yaml      dataset ids used for the Zircolite cross-check
  download.py          thin wrapper around `forge datasets download`
  data/                downloaded files (git-ignored)
tests/
  factories.py         synthetic events, manifest entries and rules for tests
  attack_factories.py  synthetic ATT&CK STIX bundle, catalogue and a minimal PDF builder
  rule_factories.py    Sigma rule YAML builders for the validator tests
  generation_factories.py  scripted chat client, RuleDraft and TTP builders
  detection_factories.py   timed synthetic Sysmon store with a held-out canary
  output_factories.py  rule and run records for the emitter and report tests
  unit/                fast tests, all I/O mocked
  integration/         real sigma-cli, the KQL sidecar and the cached-LLM path, still offline
  fixtures/            project-authored Sigma rules and a synthetic HTML advisory
scripts/
  toolchain_smoke.sh   converts pinned SigmaHQ rules with sigma-cli (and checks them out)
  zircolite_crosscheck.py  executor vs Zircolite on the cross-check pairs
  prompt_suite.sh      runs the promptfoo suite with a local model and records a pass
vendor/                git-ignored checkouts (SigmaHQ, Zircolite)
.forge-cache/          git-ignored: LLM cache, ATT&CK bundle and index, SigmaHQ index,
                       pySigma cache, report snapshots
docs/                  this site (MkDocs Material)
```

## Quality gates

Every gate from AGENTS.md A.4 runs in CI (`.github/workflows/ci.yml`). Run them locally
before pushing:

| Gate | Command |
|---|---|
| Format | `uv run ruff format --check .` |
| Lint (incl. complexity ≤ 10) | `uv run ruff check .` |
| YAML lint | `uv run yamllint --strict .` |
| Types | `uv run mypy` (strict, configured in `pyproject.toml`) |
| Dependencies | `uv run deptry .` |
| Tests + coverage | `uv run pytest -q --cov=forge --cov-fail-under=85` |
| Code security | `uv run bandit -c pyproject.toml -r forge -ll` and `uvx --from semgrep==1.188.0 semgrep scan --metrics=off --config p/python --error forge tests` |
| Dependency vulns | `uv export --frozen --all-groups --no-emit-project -o /tmp/req.txt && uv run pip-audit --strict --disable-pip --require-hashes --ignore-vuln CVE-2026-137940 -r /tmp/req.txt` (the ignore: [ADR 0026](decisions/0026-pip-audit-ignore-for-unfixed-pillow-advisory.md)) |
| Secrets | `gitleaks git .` (also a pre-commit hook) |
| Docs | `uv run mkdocs build --strict` |
| Sigma toolchain | `scripts/toolchain_smoke.sh` |
| Prompt suite gate | `uv run forge bench prompts --check` (fails if a prompt changed since the last passing `scripts/prompt_suite.sh` run) |
| Datasets and executor cross-check | `uv run forge datasets download && uv run forge datasets load && uv run forge datasets verify && uv run python scripts/zircolite_crosscheck.py` (setup in [Evaluation](evaluation.md#reproducing-the-m1-numbers)) |

`uv run pre-commit run -a` runs format, lint, YAML lint, mypy, deptry and gitleaks in one go.

## Tests

- Unit tests mock every external system: `respx` stands in for the Ollama server and
  for dataset downloads, and an in-memory class implements `ResponseCache`. No test
  needs a running model or network access.
- Dataset tests use `tests/factories.py`, which builds small synthetic Sysmon XML and
  CloudTrail events (harmless commands, placeholder hosts) and matching manifest
  entries; no test reads downloaded attack data.
- `tests/conftest.py` clears `FORGE_*` variables and runs each test in a temporary
  directory, so a developer's `.env` never leaks into results.
- Integration tests (`-m integration`) drive the real sigma-cli `convert` command and
  the CLI's cached-LLM path; they need no network.
- Each feature needs positive, negative and edge-case tests. Coverage must stay ≥ 85%
  overall and ≥ 95% on detection and scoring code once it exists.

## Changing the web UI

`forge/ui/app.py` only lays things out; put anything that computes what is shown in
`forge/ui/views.py` and unit-test it there. Test the page with
`streamlit.testing.v1.AppTest` as `tests/unit/test_ui.py` does: the `ready` fixture
gives a mocked model, an event store and indexes, so a test can press **Run** and
inspect `at.text`, `at.code`, `at.status` and the buttons. Show report or model text
with `st.text`, `st.code`, `st.json` or `st.dataframe`; where a Markdown-rendering
element (a label, heading or alert) must show it, wrap it in `plain()`. The test
`test_untrusted_text_reaches_markdown_only_through_plain` fails otherwise. To look at
the page in a browser, run `uv run forge ui` and open `http://127.0.0.1:8501`.

## Adding a CLI command

1. Put the logic in a pure, injectable function in the relevant module and unit-test it.
2. Add a thin Typer command in `forge/cli.py` with a docstring that includes an
   `Example:` line (it becomes the `--help` text).
3. Raise a module-specific `ForgeError` subclass on failure; the command converts it to
   exit code 1. Configuration problems exit with 2.
4. Document the command in `usage.md` with real output, and any new setting in
   `configuration.md` and `.env.example`.

## Adding a dataset

1. Pick a file from the pinned splunk/attack_data commit whose format the parser reads
   (`xml_wineventlog`, `json_lines` or `json_records`) and whose licence is Apache-2.0.
2. Take `sha256` and `size_bytes` from the file's Git LFS pointer (the pointer, not the
   media file, is what the Git tree stores).
3. Add an entry to `datasets/manifest.yaml`: a slug `id`, a short `description`, the
   `logsource`, `technique_ids` (verify them against ATT&CK), `behaviour_terms` (how a report names
   what was run, [ADR 0030](decisions/0030-match-datasets-by-behaviour.md)) and, if SigmaHQ has a rule
   for the behaviour, its path as `reference_rule`.
4. Download and load it (`forge datasets download --only <id>` then `load --only <id>`)
   and read its events. Write the `malicious_filter` from what the events show, never
   by running the reference rule ([ADR 0007](decisions/0007-dataset-manifest-and-labels.md)).
5. Run `forge datasets verify --only <id>` and explain any shortfall in
   [Evaluation](evaluation.md). If the logsource is new, add it to
   `SUPPORTED_LOGSOURCES` in `forge/execute/sqlite_exec.py` with a test.

## Changing the extraction prompts

The templates live in `forge/extract/prompts/` (`behaviours_*.md` for step 1,
`mapping_*.md` for step 2) and are filled by `fill()`, which replaces `{{name}}`
placeholders in one pass. Any prompt change changes every cache key, so:

1. Tune on the `dev` split only: `uv run forge bench extraction --split dev --model <tag>`.
2. Never look at `test` reports' outputs while tuning; run the whole set once at the end.
3. Commit the new `bench/results/*.json` with the prompt change and update the tables in
   [Evaluation](evaluation.md) and the README.
4. Run the prompt suite (see below) and commit `bench/promptfoo/baseline.json`.

## Adding or curating a field dictionary

A dictionary is `field_dictionaries/<name>.yaml` (format and matching rules:
[ADR 0014](decisions/0014-field-dictionaries.md)). To add a log source:

1. Copy an existing file and set `logsource` to the Sigma `product` / `category` /
   `service` the rules use. Only one dictionary per log source is accepted.
2. List the fields from the vendor's documentation and record each document under
   `sources:` with its URL and the date you checked it. Use `prefix.*` only for JSON
   objects whose keys depend on the event.
3. Run `uv run forge fields suggest <name> [--table <table>]` and add the SigmaHQ fields
   and dataset columns that are real event fields, below the
   `# Used by SigmaHQ rules but not named by the sources above:` comment.
4. Regenerate the reference page:
   `uv run forge fields reference > docs/reference/field-dictionaries.md`.
5. Check that the SigmaHQ rules for that log source still pass:
   `uv run forge validate vendor/sigma/rules/<path>/*.yml` and look only at `fields.*`
   findings (the tag checks are stricter than SigmaHQ on purpose).

Never add a field because a model invented it: the dictionary is what keeps generated
rules honest.

## Changing the generation prompts

The templates are `forge/generate/prompts/generate_system.md`, `generate_user.md`,
`repair_user.md` and `dynamic_repair_user.md` (M4), filled by the same `fill()` as the extraction prompts. The model never
writes YAML: change the `RuleDraft` schema ([ADR 0016](decisions/0016-rule-draft-schema.md))
rather than asking for a new YAML construct in a prompt. Any prompt change changes every
cache key, so re-run `uv run forge bench generation --model <tag>`, commit the new
`bench/results/m3-generation-*.json` with the prompt change and update the numbers in
[Evaluation](evaluation.md#rule-generation-m3) and the README; for the first three
templates also re-run `forge bench detection`, whose first drafts share those cache
keys. Keep the untrusted-data notes: TTP descriptions come from reports, and the
dynamic repair samples are dataset events. Never pass a held-out scorer to the
generator; `tests/unit/test_dynamic_repair.py` and `tests/unit/test_cli_detection.py`
fail if held-out events reach a prompt. `generate_system_no_fields.md` and
`generate_user_no_fields.md` are the Sigma-Bench variant without the field list: make the
same change there, except for the field-list lines (`test_messages_without_field_list`
checks they differ by nothing else).

## Running the prompt suite

Every prompt change needs a run of the promptfoo suite with no regression
([ADR 0023](decisions/0023-promptfoo-prompt-regression-suite.md)): every case that
passed in `bench/promptfoo/baseline.json` must still pass. CI's
`forge bench prompts --check` fails until the baseline matches the prompts again.

1. Prerequisites: Node.js 22.22 or later (`npx`), Ollama with the suite's models
   (`llama3.1:8b` for extraction, `qwen2.5-coder:7b` for generation),
   `uv run forge attack download` and `scripts/toolchain_smoke.sh` (SigmaHQ checkout).
2. `scripts/prompt_suite.sh` runs the ten cases with promptfoo 0.128.0 and, unless a
   case that passed in the baseline now fails, rewrites `bench/promptfoo/baseline.json`
   with the passing cases and the known failures and their reasons. A regression stops
   the script with the cases and reasons; `npx promptfoo@0.128.0 view` shows the answers.
3. Commit `baseline.json` with the prompt change. A known failure that now passes moves
   to the passing list, and from then on it is guarded too.

To add a case, add a test to `bench/promptfoo/promptfooconfig.yaml` with a single
`case` variable (`stage: behaviours | mapping | generation`, fields as in
`forge.bench.prompt_suite`) and a `description` of its own (the baseline names cases by
it); the suite file is part of the fingerprint, so re-run it.

## Adding a Sigma-Bench model or variant

Edit `bench/experiments.yaml` (models are Ollama tags; a variant sets `examples_k` and
`show_fields`), run `uv run forge bench ablation --model <tag>` (or `--variant <id>`)
for the new cells, then `uv run forge bench report` and commit the new
`bench/results/m6-*` files and the README. At most three models fit the charts'
colour-blind-safe palette ([ADR 0022](decisions/0022-sigma-bench-ablation-grid.md)).

## Adding a validator check

1. Put the check in `forge/validate/<topic>.py` as a pure function returning a list of
   `Finding`s, with a new code `<topic>.<name>`. Write the message for the model: say
   what is wrong and how to fix it.
2. Call it from `RuleValidator.validate` in `forge/validate/chain.py`.
3. Add a positive, a negative and an edge-case test in `tests/unit/test_validate.py`.
4. Document the code on the [validator reference](reference/validators.md); a test fails
   if it is missing.
5. Errors block emission and are fed back to the model, so think about false positives
   on real SigmaHQ rules before making a check an error rather than a warning.

## Adding a gold report

1. Choose a public report whose authors published ATT&CK technique IDs, with a licence
   that allows fetching it for evaluation.
2. Find an Internet Archive snapshot (`https://archive.org/wayback/available?url=...`)
   and use its `id_` URL, which returns the original bytes.
3. Download it, compute its SHA-256, and transcribe the technique IDs from the authors'
   ATT&CK table *as published* (the evaluator maps revoked IDs).
4. Add the entry to `bench/gold/ttps.yaml` with `split: test` unless the dev split is
   being rebalanced on purpose, and check `prepare_eval_text` removes the table (run
   `forge bench extraction --only <id>` and confirm no ID survives in the chunks).

## Updating ATT&CK

Change `ENTERPRISE_19_2` in `forge/attack/download.py` to the new release (version,
URL, SHA-256 and size from `mitre-attack/attack-stix-data`), add any renamed tactic to
`LEGACY_TACTIC_ALIASES`, run `forge attack download` and `forge attack index`, re-run the
benchmarks and record the change in an ADR.

## Adding a setting

Add a typed, bounded field to `forge.config.Settings` with a safe default, document it
in the class docstring, `configuration.md` and `.env.example`, and test both a valid
override and an invalid value.

## Adding a conversion target

1. Check the backend's current release and its pySigma requirement on PyPI; record the
   version in the module docstring of `forge/convert/targets.py`.
2. If it supports pySigma 2.x, add it to the main dependencies (`uv add`), add a
   `Target` member, its label and its `(backend, windows pipeline name, pipeline)` entry
   in `_PYSIGMA`, and a code-fence language in `forge/output/report.py`. If it needs
   pySigma 1.x, follow the Kusto sidecar instead
   ([ADR 0020](decisions/0020-kql-sidecar-and-conversion-pipelines.md)).
3. Test a Windows rule, a non-Windows rule and a rule the backend rejects in
   `tests/unit/test_convert.py`; update [Usage](usage.md#forge-convert).

## Recording decisions

Any non-trivial choice (library, algorithm, threshold, trade-off) gets an ADR in
`docs/decisions/` using the template in [ADR 0001](decisions/0001-record-architecture-decisions.md),
and a line in `CHANGELOG.md`.

## Commit and PR conventions

Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`), one
logical change per PR, ideally under 400 changed lines, with the milestone's acceptance
criteria restated in the description.
