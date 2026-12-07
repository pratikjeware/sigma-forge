# Threat model

Sigma Forge processes attacker-written text and attack telemetry and feeds it to an
LLM. It must not introduce the vulnerabilities it studies. This model covers the
system as designed; mitigations marked **M0** or **M1** are implemented now, the rest are
requirements for the milestone that introduces the component.

## Assets

| Asset | Why it matters |
|---|---|
| Developer host and credentials (`gh` token, `.env`) | Compromise gives repository write access |
| Generated rules and PRs | Wrong or malicious rules weaken a SOC's defences |
| Benchmark results | Misleading numbers damage credibility |
| Datasets and LLM cache | Integrity determines whether results are reproducible |

## Actors

- **Report author** (untrusted): controls report text, including prompt-injection attempts.
- **Dataset author** (untrusted): controls event content that is loaded and shown to the LLM as FP/FN samples.
- **Model** (semi-trusted): may produce malformed, oversized or adversarially steered output.
- **Contributor** (trusted after review): changes code, prompts and dictionaries via PR.

## Attack surface and STRIDE mapping

| Threat | STRIDE | Entry point | Mitigation |
|---|---|---|---|
| Prompt injection in a report steers extraction or rule logic | Tampering | Report text → prompts | Structured JSON output validated by pydantic (**M0** client); evidence quotes must appear in the source (M2); field and tag validators (M3); human review of every PR |
| Injection in dataset events (FP/FN samples) steers repair | Tampering | Dataset → repair prompt | Samples truncated (≤ 5, length-capped), quoted as data (M4); held-out scoring the repair loop never sees (M4) |
| Oversized or endless model output exhausts memory | Denial of service | Ollama responses | Hard response size cap and per-request timeout (**M0**, `FORGE_LLM_MAX_RESPONSE_BYTES`, `FORGE_LLM_TIMEOUT_S`) |
| Malformed model output flows downstream | Tampering | Ollama responses | Schema validation with `LLMSchemaError` (**M0**) |
| Malicious PDF/HTML exploits a parser | Elevation of privilege | Ingestion | Size and page limits, parse in-process without executing content, no script execution (M2) |
| Executing attack samples on the host | Elevation of privilege | Datasets | Datasets are text telemetry parsed as XML/JSON data only, never executed (**M1**); Atomic Red Team runs only in a disposable VM (AGENTS.md A.6) |
| Tampered or swapped dataset file changes results | Tampering | Dataset download | Pinned source commit, HTTPS to allow-listed hosts only, SHA-256 and size from the upstream LFS pointer verified before the file is moved into place (**M1**) |
| Malicious XML (entity expansion, external entities) in a dataset | Denial of service / Information disclosure | Event parser | `defusedxml` with DTDs forbidden (**M1**) |
| Oversized or deeply nested dataset exhausts memory or disk | Denial of service | Download, parser, loader | Download capped at the declared size; 4 MiB per line/event, 32 nesting levels, 256 MiB per record file, 2,000,000 events per file, 1,900 columns per table, 1 MiB manifest and rule files (**M1**) |
| Event field names inject SQL or overwrite bookkeeping columns | Tampering | Loader | Identifiers quoted by `quote_identifier()` (NUL rejected), all values bound as parameters, `_`-prefixed field names rejected (**M1**, issue #9) |
| Path traversal via manifest paths or ids | Tampering | Manifest | Ids are slugs, paths reject `.`/`..` segments, files are written as `<id>.log`/`.json` inside `FORGE_DATASETS_DIR` (**M1**) |
| Third-party cross-check tool runs with project credentials | Elevation of privilege | Zircolite | Out-of-tree checkout pinned by commit, own environment, run without a shell on local files only; never part of the package (**M1**, ADR 0009) |
| Path traversal via model-chosen filenames | Tampering | Emitter | Slugified names, writes confined to the output directory (M5); cache keys are hex-only and validated (**M0**) |
| Secrets committed to git | Information disclosure | Contributors | `.env` git-ignored, `.env.example` only, gitleaks in pre-commit and CI (**M0**) |
| Compromised dependency or CI action | Tampering | Supply chain | `uv.lock` pinning, `pip-audit`, actions pinned by commit SHA, Dependabot (**M0**) |
| Cache poisoning alters benchmark results | Repudiation / Tampering | `.forge-cache/` | Cache is local and git-ignored; committed benchmark inputs are reviewed; entries are re-validated against schemas on read (**M0**) |
| Ollama exposed to the network | Information disclosure | Ollama API | Default URL is loopback `127.0.0.1:11434`; docs warn against `OLLAMA_HOST=0.0.0.0` (**M0**) |

## ATLAS mapping

| MITRE ATLAS technique | Relevance |
|---|---|
| AML.T0051.001 LLM Prompt Injection: Indirect | Reports and dataset events are attacker-controlled input to prompts |
| AML.T0054 LLM Jailbreak | Mitigated by structured output and downstream validators rather than prompt wording |

ATLAS IDs verified against `mitre-atlas/atlas-data` (`dist/ATLAS.yaml`, commit
`1d789c0`, 2026-11-27); re-verify when extending this table.

## Out of scope

- Security of the Ollama binary and model weights themselves (use official releases).
- Attacks requiring control of the developer's machine.
- Correctness of third-party SIEMs that consume the converted queries.
