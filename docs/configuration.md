# Configuration

Settings are typed (`forge.config.Settings`, built on `pydantic-settings`) and read
from environment variables prefixed with `FORGE_`, then from a `.env` file in the
working directory. `.env` is git-ignored; copy `.env.example` to start. Invalid values
stop the CLI with exit code 2 and a message naming every offending variable.

| Variable | Type | Default | Effect |
|---|---|---|---|
| `FORGE_OLLAMA_URL` | URL | `http://127.0.0.1:11434` | Base URL of the Ollama HTTP API. Keep it on loopback. |
| `FORGE_MODEL` | string (1–200 chars) | `qwen2.5:7b-instruct` | Default generation model tag for all LLM calls. |
| `FORGE_EMBED_MODEL` | string (1–200 chars) | `nomic-embed-text` | Embedding model for retrieval indexes (used from M2). `forge doctor` checks it is installed. |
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
