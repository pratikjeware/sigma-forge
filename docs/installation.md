# Installation

## Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Python | 3.12.x | Managed by `uv`; the project pins `>=3.12,<3.13` |
| [uv](https://docs.astral.sh/uv/) | 0.11 or newer | Creates the virtualenv and installs from `uv.lock` |
| git | any recent | |
| [Ollama](https://ollama.com/download) | latest | Local LLM runtime; needed for `forge llm check` and later milestones |
| Go | optional | Only if you want to run gitleaks outside pre-commit |

## Install

```bash
git clone https://github.com/pratikjeware/sigma-forge.git
cd sigma-forge
uv sync              # installs runtime, dev, docs and Sigma toolchain groups from uv.lock
uv run forge --help
```

`uv sync` installs `sigma-cli` and the pySigma Splunk, Elasticsearch and SQLite
backends. The Kusto (KQL) backend still requires pySigma 1.x, so it lives in its own
locked environment ([ADR 0020](decisions/0020-kql-sidecar-and-conversion-pipelines.md)):

```bash
uv sync --project toolchains/kusto --locked   # creates toolchains/kusto/.venv (pySigma 1.5.1)
```

`forge convert` and `forge run` need it unless `--target` leaves KQL out.
The web UI (`forge ui`) needs the `ui` extra (Streamlit), which `uv sync` installs with
the dev group; for a runtime-only install use `uv sync --no-dev --extra ui` or
`pip install 'sigma-forge[ui]'`.
`forge run --pr` also needs `git` and the [GitHub CLI](https://cli.github.com/)
signed in (`gh auth login`).

## Set up Ollama and the candidate models

=== "macOS"

    ```bash
    brew install ollama        # or download the app from ollama.com
    ollama serve &             # the macOS app starts the server automatically
    ```

=== "Linux"

    ```bash
    curl -fsSL https://ollama.com/install.sh | sh   # read the script first
    systemctl --user start ollama || ollama serve &
    ```

Pull two or three candidate generation models and the embedding model. These are the
M0 candidates (7–8B instruct models fit in 16 GB RAM at Q4_K_M quantisation):

```bash
ollama pull qwen2.5:7b-instruct
ollama pull llama3.1:8b
ollama pull qwen2.5-coder:7b
ollama pull nomic-embed-text
```

Then confirm the whole toolchain and record throughput on your machine:

```bash
uv run forge doctor
for m in qwen2.5:7b-instruct llama3.1:8b qwen2.5-coder:7b; do
  uv run forge llm check --model "$m" --runs 3
done
```

## Fetch the datasets (M1)

The labelled attack datasets are downloaded, never committed. About 6.6 MB in total:

```bash
scripts/toolchain_smoke.sh          # pinned SigmaHQ checkout in vendor/sigma (reference rules)
uv run forge datasets download      # 46 files into datasets/data, SHA-256 checked
uv run forge datasets load          # SQLite event store at .forge-cache/events.sqlite
uv run forge datasets verify        # score each reference rule
```

Downloads go to `media.githubusercontent.com` (splunk/attack_data at a pinned commit).
Behind a proxy, set `HTTPS_PROXY` as usual; `httpx` honours it.

## Fetch ATT&CK and build the technique index (M2)

```bash
uv run forge attack download        # ATT&CK Enterprise 19.2 STIX bundle (54 MB), SHA-256 checked
uv run forge attack index           # embeds 697 techniques with nomic-embed-text (about 20 s)
```

The bundle comes from `raw.githubusercontent.com` (mitre-attack/attack-stix-data); both
files go to `.forge-cache/attack/`. `forge bench extraction` also downloads the 15
gold-set report snapshots from `web.archive.org` on first use (about 2 MB).

## Build the SigmaHQ example index (M3)

```bash
uv run forge sigma index            # embeds ~3,160 SigmaHQ rules from vendor/sigma (a few minutes)
```

It needs `scripts/toolchain_smoke.sh` (which checks out `vendor/sigma` at the pinned
commit), the ATT&CK bundle and the embedding model, and writes
`.forge-cache/sigma/sigma-index.npz`. `sigma check` runs offline from the ATT&CK bundle,
so rule validation needs no network. With `FORGE_EXAMPLES_K=0` generation runs without
the index.

!!! warning "Keep Ollama on loopback"
    The default `FORGE_OLLAMA_URL` is `http://127.0.0.1:11434`. Do not set
    `OLLAMA_HOST=0.0.0.0` on a shared network: the Ollama API has no authentication.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Cannot reach Ollama at http://127.0.0.1:11434/` | The server is not running: start the Ollama app or `ollama serve` |
| `generation model '…' is not installed` (or extraction, embedding) | `ollama pull <model>` or set `FORGE_MODEL` / `FORGE_EXTRACT_MODEL` / `FORGE_EMBED_MODEL` to an installed tag (`ollama list`) |
| `timed out` from `forge llm check` | First load of a model is slow; raise `FORGE_LLM_TIMEOUT_S` or use a smaller model |
| `does not match schema SmokeAnswer` | The model ignored the schema; try another model and record it in the M0 notes |
| `Invalid configuration: FORGE_…` | Fix the named variable in your environment or `.env` |
| `sigma: command not found` | Run commands through `uv run`, or activate `.venv` |
| `checksum mismatch` from `forge datasets download` | The file changed or the download was corrupted; nothing is kept. Re-run; if it persists, the manifest entry needs review |
| `Cannot load dataset ...: No such file or directory` | Run `forge datasets download` (for that `--only` id) before `load` |
| `Dataset '...' is not loaded` | Run `forge datasets load` before `verify` or `execute --dataset` |
| `Cannot read rule file vendor/sigma/rules/...` | Run `scripts/toolchain_smoke.sh` or point `FORGE_SIGMA_RULES_DIR` at a SigmaHQ `rules/` checkout |
| `Cannot read the ATT&CK bundle ...` | Run `forge attack download` |
| `Cannot read index ...` or `Index ... was built for ...` | Run the command the message names: `forge attack index` for the technique index, `forge sigma index` for the SigmaHQ example index (again after changing the embedding model, prefixes, ATT&CK release or `vendor/sigma`) |
| `No field dictionary named ...` or `[skip] ...: no field dictionary for log source` | Only the log sources in `forge fields list` are supported; see [Development](development.md#adding-or-curating-a-field-dictionary) to add one |
| Every generated rule fails with `sigma.attacktag` | The ATT&CK bundle is missing or not the pinned release; run `forge attack download` |
| `Snapshot of ... has SHA-256 ...` | A cached snapshot is corrupt (delete the named file) or the archive changed the bytes (the gold entry needs review) |
| Extraction is very slow (a few tokens/s) | The Mac went to sleep or another model is loaded at the same time; check `ollama ps`, keep the machine awake during benchmarks |
| `sigma check` fails fetching MITRE D3FEND data | The standalone `sigma check` downloads reference data and needs internet access to `github.com`; `forge validate` runs the same checks offline |
