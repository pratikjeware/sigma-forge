# Configuration

Settings are typed (`forge.config.Settings`, built on `pydantic-settings`) and read
from environment variables prefixed with `FORGE_`, then from a `.env` file in the
working directory. `.env` is git-ignored; copy `.env.example` to start. Invalid values
stop the CLI with exit code 2 and a message naming every offending variable.

| Variable | Type | Default | Effect |
|---|---|---|---|
| `FORGE_OLLAMA_URL` | URL | `http://127.0.0.1:11434` | Base URL of the Ollama HTTP API. Keep it on loopback. |
| `FORGE_MODEL` | string (1–200 chars) | `qwen2.5-coder:7b` | Default chat model for rule generation, detection and `forge run`'s rules (Sigma-Bench's best, [ADR 0025](decisions/0025-generation-prompt-and-per-stage-models.md)). |
| `FORGE_EXTRACT_MODEL` | string (1–200 chars) | `llama3.1:8b` | Default chat model for TTP extraction (`forge extract`, `forge bench extraction`, `forge run`'s extraction; M2's best). |
| `FORGE_EMBED_MODEL` | string (1–200 chars) | `nomic-embed-text` | Embedding model for the ATT&CK technique index and retrieval queries. `forge doctor` checks it is installed. Changing it requires `forge attack index`. |
| `FORGE_TEMPERATURE` | float, 0.0–2.0 | `0.0` | Sampling temperature. Only temperature 0 responses are cached, so evaluation stays reproducible. |
| `FORGE_SEED` | int | `42` | Seed sent to the model and used for all other randomness. |
| `FORGE_LLM_TIMEOUT_S` | float, > 0 and ≤ 3600 | `300` | Timeout for each LLM HTTP request, in seconds. |
| `FORGE_LLM_MAX_RESPONSE_BYTES` | int, > 0 and ≤ 64 MiB | `4194304` (4 MiB) | Responses larger than this are rejected without being fully read. |
| `FORGE_CACHE_DIR` | path | `.forge-cache/llm` | Directory for cached deterministic LLM responses. |
| `FORGE_DATASETS_MANIFEST` | path | `datasets/manifest.yaml` | Dataset catalogue read by `forge datasets ...` (at most 1 MiB). |
| `FORGE_DATASETS_DIR` | path | `datasets/data` | Where downloaded dataset files are stored. Git-ignored; never commit it. |
| `FORGE_EVENTS_DB` | path | `.forge-cache/events.sqlite` | SQLite event store written by `forge datasets load` and read by `forge execute`. |
| `FORGE_SIGMA_RULES_DIR` | path | `vendor/sigma/rules` | SigmaHQ `rules/` checkout used to resolve each dataset's `reference_rule`; `scripts/toolchain_smoke.sh` creates it at the pinned commit. |
| `FORGE_DATASET_TIMEOUT_S` | float, > 0 and ≤ 3600 | `120` | Per-request timeout for dataset downloads, in seconds. |
| `FORGE_ATTACK_BUNDLE` | path | `.forge-cache/attack/enterprise-attack-19.2.json` | The pinned ATT&CK Enterprise STIX bundle, written by `forge attack download` (at most 256 MiB). |
| `FORGE_ATTACK_INDEX` | path | `.forge-cache/attack/attack-index.npz` | Technique vector index written by `forge attack index`. Refused if built from another ATT&CK release, embedding model or prefix. |
| `FORGE_EMBED_DOCUMENT_PREFIX` | string (≤ 100 chars) | `search_document: ` | Prefix put before every indexed document (what nomic-embed-text expects). Changing it requires `forge attack index`. |
| `FORGE_EMBED_QUERY_PREFIX` | string (≤ 100 chars) | `search_query: ` | Prefix put before every retrieval query. |
| `FORGE_INGEST_MAX_BYTES` | int, > 0 and ≤ 256 MiB | `20971520` (20 MiB) | Largest report accepted, from a URL or a file. Larger downloads are aborted mid-stream. |
| `FORGE_INGEST_MAX_PDF_PAGES` | int, 1–5000 | `300` | Largest PDF accepted, in pages. |
| `FORGE_INGEST_TIMEOUT_S` | float, > 0 and ≤ 600 | `60` | Per-request timeout for fetching reports and the ATT&CK bundle. |
| `FORGE_CHUNK_TOKENS` | int, 200–32000 | `600` | Chunk size in *estimated* tokens (4 characters per token). Smaller chunks make the model list more behaviours ([ADR 0013](decisions/0013-two-step-ttp-extraction.md)). |
| `FORGE_CHUNK_OVERLAP_TOKENS` | int, 0–4000 | `60` | Estimated tokens of trailing paragraphs repeated at the start of the next chunk; must be under half of `FORGE_CHUNK_TOKENS`. |
| `FORGE_CANDIDATES_K` | int, 1–50 | `10` | Candidate techniques retrieved for each extracted behaviour. |
| `FORGE_MIN_CONFIDENCE` | float, 0.0–1.0 | `0.0` | Technique picks the model rates below this are dropped (rejection reason "confidence below the threshold"). Applied after the model answers, so changing it does not invalidate cached answers. |
| `FORGE_THINK` | `true` / `false` / unset | unset | Ollama's `think` flag for reasoning models such as qwen3 (which think by default and spend hundreds of tokens per answer). Unset sends nothing and keeps the model's default. |
| `FORGE_EXTRACT_NUM_CTX` | int, 2048–131072 | `8192` | Context window requested for extraction calls. Ollama's default (4096) silently truncates long prompts. |
| `FORGE_REPORTS_CACHE_DIR` | path | `.forge-cache/reports` | Where gold-set report snapshots are cached (as `<sha256>.bin`, verified on every read). |
| `FORGE_FIELD_DICTIONARIES_DIR` | path | `field_dictionaries` | Directory of field dictionaries, one YAML file per Sigma log source (each at most 1 MiB; two files for the same log source are refused). See the [reference](reference/field-dictionaries.md). |
| `FORGE_SIGMA_INDEX` | path | `.forge-cache/sigma/sigma-index.npz` | SigmaHQ example index written by `forge sigma index`. Refused if built with another embedding model or prefix. |
| `FORGE_PYSIGMA_CACHE_DIR` | path | `.forge-cache/pysigma` | Cache directory for pySigma's ATT&CK data, filled from `FORGE_ATTACK_BUNDLE` so `sigma check` never downloads ([ADR 0015](decisions/0015-sigma-check-offline.md)). |
| `FORGE_EXAMPLES_K` | int, 0–10 | `3` | SigmaHQ rules (same log source) shown to the model as examples. 0 disables retrieval, so `forge sigma index` is not needed. |
| `FORGE_MAX_REPAIRS` | int, 0–3 | `3` | Repair turns after the first draft when it fails validation. 0 measures single-shot generation. |
| `FORGE_GENERATE_NUM_CTX` | int, 2048–131072 | `8192` | Context window requested for generation and repair calls (the prompt holds the field list, examples and the previous draft). |
| `FORGE_RULE_AUTHOR` | string (1–200 chars) | `Sigma Forge` | `author` written into every generated rule. |
| `FORGE_GENERATION_TASKS` | path | `bench/generation/tasks.yaml` | Task file for `forge bench generation` and `forge bench detection` (at most 1 MiB). |
| `FORGE_MAX_DYNAMIC_REPAIRS` | int, 0–3 | `3` | Repair turns after a valid rule fails its dev-split test (`forge bench detection`). 0 stops at static repair. Static repairs during the dynamic phase still come from `FORGE_MAX_REPAIRS` ([ADR 0018](decisions/0018-dev-held-out-split-and-dynamic-repair.md)). |
| `FORGE_MIN_RECALL` | float, 0.0–1.0 | `0.8` | Dev-split recall below which a valid rule is sent back for a dynamic repair. Not applied when the dev split has no malicious event. |
| `FORGE_MAX_FALSE_POSITIVES` | int, 0–10000 | `0` | Benign dev-split events a valid rule may match before it is sent back for a dynamic repair. |
| `FORGE_EXPERIMENTS` | path | `bench/experiments.yaml` | The Sigma-Bench grid (models and context variants) for `forge bench ablation`, `forge bench report` and `forge bench --cached` (at most 64 KiB). |
| `FORGE_RESULTS_DIR` | path | `bench/results` | Where `forge bench ablation` writes cell results and `forge bench report` reads them and writes the summary, table and charts. |
| `FORGE_RUNS_DB` | path | `.forge-cache/runs.sqlite` | SQLite file where `forge bench detection` and `forge run` (and `forge bench ablation`) record every attempt, its findings, dev score and the held-out scores ([schema](evaluation.md#iteration-records)). |
| `FORGE_KUSTO_TOOLCHAIN_DIR` | path | `toolchains/kusto` | The isolated pySigma 1.x environment used for KQL conversion (`forge convert`, `forge run`); set it up with `uv sync --project toolchains/kusto --locked` ([ADR 0020](decisions/0020-kql-sidecar-and-conversion-pipelines.md)). Its `.venv/bin/python` and `kql_convert.py` must exist when KQL is requested. |
| `FORGE_LOG_LEVEL` | `DEBUG` / `INFO` / `WARNING` / `ERROR` | `INFO` | Minimum log level. |
| `FORGE_LOG_FORMAT` | `text` / `json` | `text` | `json` prints one JSON object per log line on stderr. |

Environment variables take precedence over `.env`. Keys in `.env` that are not Sigma
Forge settings are ignored, so the file can be shared with other tools; check spelling
against this table, because a misspelt `FORGE_` key is ignored too.

## Example

```bash
export FORGE_MODEL=llama3.1:8b
export FORGE_LOG_FORMAT=json
uv run forge llm check --runs 1
```
