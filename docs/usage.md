# Usage

All commands accept `--help`. Results go to stdout; diagnostics go to stderr through
logging (set `FORGE_LOG_FORMAT=json` for machine-readable logs).

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | A check failed (toolchain, Ollama, schema validation) |
| 2 | Invalid usage or configuration |

## `forge version`

Print the installed version.

```console
$ uv run forge version
0.1.0
```

## `forge doctor`

Check the Sigma toolchain and the Ollama server: converts a built-in Sigma rule to
Splunk SPL with pySigma, lists the installed models and confirms that `FORGE_MODEL`
and `FORGE_EMBED_MODEL` are among them (an untagged name such as `nomic-embed-text`
matches `nomic-embed-text:latest`).

```console
$ uv run forge doctor
[ok] pySigma Splunk conversion: Image="*\\powershell.exe" CommandLine="* -enc *"
[ok] Ollama at http://127.0.0.1:11434/: 4 model(s) installed
[ok] generation model 'qwen2.5:7b-instruct' is installed
[ok] embedding model 'nomic-embed-text' is installed
```

When Ollama is not running:

```console
$ uv run forge doctor
[ok] pySigma Splunk conversion: Image="*\\powershell.exe" CommandLine="* -enc *"
error: Cannot reach Ollama at http://127.0.0.1:11434/: [Errno 111] Connection refused. Is `ollama serve` running?
```

## `forge llm check`

Prove that a model returns JSON that matches a schema and measure its generation
throughput. The prompt asks for the ATT&CK technique behind a one-sentence behaviour;
the answer must validate against this schema:

| Field | Type | Constraint |
|---|---|---|
| `technique_id` | string | `T1234` or `T1234.001` |
| `tactic` | string | 1–64 characters |
| `confidence` | number | 0.0–1.0 |

| Option | Default | Effect |
|---|---|---|
| `--model TEXT` | `FORGE_MODEL` | Model tag to test |
| `--runs INTEGER` | 3 | Repetitions (1–20) averaged for tokens/sec |
| `--cached / --no-cached` | `--no-cached` | Allow answers from the response cache (timings are then not measured) |

```console
$ uv run forge llm check --model qwen2.5:7b-instruct --runs 3
[ok] qwen2.5:7b-instruct returned schema-valid JSON in 3 run(s): {"technique_id":"T1059.001","tactic":"execution","confidence":0.9}
tokens/sec (mean): <your machine's number>
```

Tokens/sec is `eval_count / eval_duration × 10⁹` as reported by Ollama, averaged over
runs that were not served from the cache.

## Sigma toolchain directly

`sigma-cli` is installed in the project environment:

```bash
uv run sigma list targets
uv run sigma convert -t splunk -p splunk_windows path/to/rule.yml
uv run sigma convert -t lucene -p ecs_windows path/to/rule.yml
uv run sigma convert -t sqlite --without-pipeline path/to/rule.yml
scripts/toolchain_smoke.sh      # converts a pinned sample of SigmaHQ rules
```
