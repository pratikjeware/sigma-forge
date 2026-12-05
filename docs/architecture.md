# Architecture

## Components

```mermaid
flowchart LR
    R[Threat report<br/>URL / PDF / Markdown] --> I[Ingest]
    I --> X[TTP extractor<br/>LLM + JSON schema]
    X --> G[Rule generator<br/>LLM + JSON schema]
    G --> V{Validators<br/>sigma check · fields · tags}
    V -- errors --> P[Repair<br/>LLM, ≤ 3 iterations]
    P --> V
    V -- ok --> E[Executor<br/>pySigma SQLite / Zircolite]
    E --> S[Scorer<br/>TP / FP / FN on held-out split]
    S -- below threshold --> P
    S -- ok --> C[Converter<br/>SPL · Lucene · KQL]
    C --> O[Emitter<br/>files · branch · PR]
    KB[(ATT&CK STIX)] -.RAG.-> X
    SQ[(SigmaHQ rules)] -.RAG.-> G
    FD[(Field dictionaries)] -.grounding.-> G
    FD -.-> V
    DS[(Attack + benign datasets)] --> E
```

| Package / module | Responsibility | Milestone |
|---|---|---|
| `forge.config` | Typed settings from `FORGE_*` env vars and `.env` | M0 ✔ |
| `forge.logging_config` | Text or JSON structured logs to stderr | M0 ✔ |
| `forge.llm.client` | Ollama HTTP client: JSON-schema output, validation, bounded reads | M0 ✔ |
| `forge.llm.cache` | Deterministic response cache keyed by (model, request hash) | M0 ✔ |
| `forge.llm.smoke` | Structured-output smoke check and tokens/sec measurement | M0 ✔ |
| `forge.toolchain` | pySigma self-check used by `forge doctor` | M0 ✔ |
| `forge.cli` | `forge` command line (Typer) | M0 ✔ (grows each milestone) |
| `forge.ingest` | HTML / PDF to clean, chunked text | M2 |
| `forge.rag` | ATT&CK and SigmaHQ indexes (Chroma) | M2–M3 |
| `forge.models` | Pydantic models: `TTP`, `RuleDraft`, `TestResults`, `RuleArtifact` | M2–M3 |
| `forge.validate` | `sigma check`, field dictionary and ATT&CK tag validators | M3 |
| `forge.execute` | Dataset loader, pySigma SQLite and Zircolite executors | M1 |
| `forge.score` | Event-level scoring and zero-hit detection | M4 |
| `forge.convert` | pySigma backends to SPL / Lucene / KQL | M5 |
| `forge.graph` | LangGraph state machine wiring the stages | M3–M4 |
| `forge.emit` | Rule files, tests, reports, Git branch and PR | M5 |

## Design principles

- **Pure logic separated from I/O.** HTTP clients, caches and the filesystem are
  injected, so every stage is unit-testable with fakes. `OllamaClient` takes an
  `httpx.Client` and a `ResponseCache`; tests use `respx` and an in-memory cache.
- **Untrusted by default.** Report text, dataset events and model output are data. Model
  answers are validated against pydantic schemas before use; response sizes and
  timeouts are bounded.
- **Fail loudly.** Each module has its own exception types deriving from
  `forge.errors.ForgeError`; the CLI turns them into actionable messages and non-zero
  exit codes.
- **Deterministic evaluation.** Temperature 0, fixed seeds and the response cache make
  benchmark numbers reproducible.

## Sequence: `forge llm check` (M0)

```mermaid
sequenceDiagram
    actor U as User
    participant CLI as forge.cli
    participant S as forge.llm.smoke
    participant C as OllamaClient
    participant K as FileResponseCache
    participant O as Ollama server
    U->>CLI: forge llm check --model M --runs N
    CLI->>CLI: load_settings() and configure_logging()
    loop N runs
        CLI->>S: run_smoke_check()
        S->>C: chat_structured(M, prompt, SmokeAnswer)
        alt --cached and entry exists
            C->>K: get(key)
            K-->>C: CachedResponse
        else
            C->>O: POST /api/chat {format: JSON schema, temperature 0, seed}
            O-->>C: message.content, eval_count, eval_duration
            C->>K: put(key) (only with --cached)
        end
        C->>C: validate content against SmokeAnswer
        C-->>S: StructuredResult
    end
    S-->>CLI: SmokeReport
    CLI-->>U: schema-valid answer and mean tokens/sec
```

## Trust boundaries

```mermaid
flowchart TB
    subgraph Host["Developer machine (trusted code)"]
        CLI[forge CLI and pipeline]
        Cache[(LLM cache, SQLite runs)]
    end
    subgraph Local["Local services (semi-trusted)"]
        Ollama[Ollama server and models]
    end
    subgraph Ext["External content (untrusted data)"]
        Reports[Threat reports]
        Datasets[Attack datasets]
        Sigma[SigmaHQ rules]
    end
    Reports -- text only, size-bounded --> CLI
    Datasets -- parsed as data, never executed --> CLI
    Sigma -- YAML parsed by pySigma --> CLI
    CLI -- HTTP, timeout, size cap --> Ollama
    Ollama -- schema-validated JSON --> CLI
    CLI --> Cache
```

The [threat model](threat-model.md) lists the assets, actors and mitigations for each
boundary.
