# Architecture

## Components

```mermaid
flowchart LR
    R[Threat report<br/>URL / PDF / Markdown] --> I[Ingest]
    I --> X[TTP extractor<br/>LLM + JSON schema]
    X --> G[Rule generator<br/>LLM + JSON schema]
    G --> V{Validators<br/>sigma check · fields · tags · IOC lint}
    V -- errors --> P[Repair<br/>LLM, ≤ 3 iterations]
    P --> V
    V -- ok --> E[Executor<br/>pySigma SQLite / Zircolite]
    E --> S[Scorer<br/>TP / FP / FN on the dev split]
    S -- below threshold, ≤ 3 --> P
    S -- ok --> C[Converter<br/>SPL · Lucene · ES|QL · KQL]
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
| `forge.cli`, `forge.cli_datasets`, `forge.cli_extract`, `forge.cli_generate`, `forge.cli_detection`, `forge.cli_run`, `forge.cli_bench`, `forge.cli_ui`, `forge.cli_support` | `forge` command line (Typer): M0 commands, `datasets` group and `execute` (M1), `attack` group, `extract` and `bench extraction` (M2), `sigma index`, `fields` group, `validate`, `generate` and `bench generation` (M3), `score`, `bench reference` and `bench detection` (M4), `convert` and `run` (`cli_run`, M5), `bench ablation`, `bench report`, `bench prompts` and `bench --cached` (`cli_bench`, M6), `ui` (`cli_ui`, M7), shared exit codes | M0 ✔, M1 ✔, M2 ✔, M3 ✔, M4 ✔, M5 ✔, M6 ✔, M7 ✔ |
| `forge.datasets.manifest` | Validated dataset catalogue and the ground-truth label filter | M1 ✔ |
| `forge.datasets.download` | Idempotent, size-capped, checksummed downloads | M1 ✔ |
| `forge.ingest` | Bounded fetching (`fetch`), HTML/PDF/Markdown to text (`convert`, trafilatura and pypdfium2), behaviour-section filter (`sections`), estimated-token chunking (`chunk`) | M2 ✔ |
| `forge.attack` | ATT&CK STIX catalogue (`catalog`), pinned bundle download (`download`), technique validators (`validate`) | M2 ✔ |
| `forge.rag` | Exact numpy vector index (`vector_index`, with an ID filter), the ATT&CK technique retriever (`attack_index`) and the SigmaHQ rule corpus, index and log-source-filtered example retriever (`sigma_index`) | M2 ✔, M3 ✔ |
| `forge.extract` | Two-step TTP extractor (behaviours, then per-behaviour mapping) and its prompts | M2 ✔ |
| `forge.bench` | Gold sets, snapshot fetching, metrics, the extraction benchmark (M2), the generation benchmark (`generation`, M3) the held-out detection benchmark and reference baseline (`detection`, M4), the Sigma-Bench grid (`ablation`), summary (`report`), charts (`charts`) and the promptfoo suite hooks (`prompt_suite`, M6) | M2 ✔, M3 ✔, M4 ✔, M6 ✔ |
| `forge.models` | Pydantic models: `TTP`, `Observable`, `LogSource` and the raw LLM answer shapes (M2); the README's `TestResults` is `forge.score.Score` (M4); the README's `RuleArtifact` is `forge.output.record.RuleRecord` (M5) | M2 ✔, M5 ✔ |
| `forge.fields` | Field dictionaries (`dictionary`), curation helpers (`suggest`) and the generated reference page (`reference`) | M3 ✔ |
| `forge.validate` | Validator chain (`chain`): `sigma check` in process and offline (`schema`), field dictionary (`fields`), rules that can never match (`logic`), ATT&CK tags (`attack_tags`), IOC-only lint (`ioc`) | M3 ✔ |
| `forge.generate` | `RuleDraft` schema and YAML rendering (`draft`), the generator with its static and dynamic repair loop and final-rule selection (`generator`), the dynamic repair criteria and prompt (`dynamic`), leaving out blocking conditions (`prune`) and the prompt templates | M3 ✔, M4 ✔ |
| `forge.execute.parse` | Bounded parsers: Windows XML events (defusedxml), JSON lines, JSON record files; flattening to Sigma field names | M1 ✔ |
| `forge.execute.loader` | SQLite event store: one table per log source, labels, idempotent loads | M1 ✔ |
| `forge.execute.sqlite_exec` | pySigma SQLite backend with Sysmon and table-routing pipelines; returns matched row ids | M1 ✔ |
| `forge.execute.evaluate` | Recall and false-positive counts of a rule against one dataset's labels | M1 ✔ |
| `forge.execute.split` | Dev/held-out split of every dataset by event time, per label ([ADR 0018](decisions/0018-dev-held-out-split-and-dynamic-repair.md)) | M4 ✔ |
| `forge.score` | Event-level scoring of a rule on one dataset split: TP, FP, FN, precision, recall, F1, zero-hit, noise, rendered FN/FP samples; the scorer is bound to one split when built | M4 ✔ |
| `forge.runs` | Append-only SQLite record of benchmark runs, every attempt and the held-out scores; read-only reader for the UI | M4 ✔, M7 ✔ |
| `forge.convert` | Conversion to Splunk SPL, Elastic Lucene and ES\|QL in process (`targets`) and to KQL through the isolated pySigma 1.x sidecar (`kusto`), pipelines chosen by log source ([ADR 0020](decisions/0020-kql-sidecar-and-conversion-pipelines.md)) | M5 ✔ |
| `forge.pipeline` | One TTP to an emittable record: dictionary, dataset lookup, generation with dev-split repair, held-out score, conversions, test events. Not a graph framework: stages are plain Python ([ADR 0019](decisions/0019-plain-python-orchestration.md)) | M5 ✔ |
| `forge.output` | Rule and run records (`record`, the README's `RuleArtifact`), test events from the event store (`samples`), Markdown reports and the score table (`report`), the file layout (`emit`) and the git/gh pull request workflow (`pr`) ([ADR 0021](decisions/0021-output-layout-and-pull-request-workflow.md)) | M5 ✔ |
| `forge.flow` | The `forge run` flow as observable steps (`run_report`, `pull_request`), shared by the CLI and the web UI ([ADR 0025](decisions/0025-streamlit-web-ui.md)) | M7 ✔ |
| `forge.ui`, `forge.cli_ui` | Streamlit web UI: layout (`app`), view functions such as attempt diffs, score rows and the zip bundle (`views`); `forge ui` serves it on 127.0.0.1 only | M7 ✔ |
| `forge.proc` | The one place that starts programs (git, gh, the KQL sidecar): absolute paths, argument lists, no shell, timeouts, bounded output | M5 ✔ |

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

## Data flow: datasets and executor (M1)

```mermaid
flowchart LR
    M[datasets/manifest.yaml<br/>path · sha256 · logsource · malicious_filter] --> D[download<br/>HTTPS, size cap, SHA-256]
    D --> F[(datasets/data/<br/>git-ignored)]
    F --> P[parse<br/>defusedxml · JSON, bounded]
    P --> L[loader<br/>label each event]
    M -. malicious_filter .-> L
    L --> DB[(events.sqlite<br/>one table per log source)]
    R[Sigma rule] --> C[compile<br/>sysmon pipeline + table routing<br/>pySigma SQLite backend]
    C --> X[executor<br/>SELECT _row ...]
    DB --> X
    X --> E[evaluate<br/>recall · FP in file · benign elsewhere]
    DB --> E
```

| Table column | Meaning |
|---|---|
| `_row` | Integer primary key; what the executor returns |
| `_dataset` | Manifest id of the source file |
| `_malicious` | Ground-truth label (1 or 0) from `malicious_filter` |
| `_raw` | The flattened event as JSON |
| any other | One `TEXT COLLATE NOCASE` column per Sigma field name (`CommandLine`, `userIdentity.arn`, ...) |

Design records: [ADR 0007](decisions/0007-dataset-manifest-and-labels.md) (manifest and
labels), [ADR 0008](decisions/0008-sqlite-event-store.md) (store and executor),
[ADR 0009](decisions/0009-zircolite-cross-check.md) (cross-check).

## Sequence: `forge execute --dataset` (M1)

```mermaid
sequenceDiagram
    actor U as User
    participant CLI as forge.cli_datasets
    participant EV as evaluate_rule
    participant EX as SigmaExecutor
    participant PS as pySigma (SQLite backend)
    participant DB as EventStore (SQLite)
    U->>CLI: forge execute rule.yml --dataset ID
    CLI->>CLI: read_rule() (≤ 1 MiB) and EventStore.open()
    CLI->>EV: evaluate_rule(store, rule, ID)
    EV->>DB: loaded() → table of ID
    EV->>EX: run(rule)
    EX->>PS: convert(rule, sysmon_pipeline + table_pipeline, "zircolite" format)
    PS-->>EX: SELECT ..., table, required fields
    EX->>DB: add missing columns as NULL, run SELECT _row FROM (...)
    DB-->>EX: matched row ids
    EX-->>EV: RuleMatches
    EV->>DB: row ids: malicious in ID, benign in ID, benign elsewhere
    EV-->>CLI: RuleEvaluation (recall, FP counts)
    CLI-->>U: [ok]/[--] line
```

## Data flow: TTP extraction (M2)

```mermaid
flowchart LR
    U[URL or file] --> F[fetch / read<br/>http(s) only, 20 MiB cap]
    F --> C[convert<br/>trafilatura · pypdfium2]
    C --> S[sections<br/>drop IOCs, guidance, boilerplate]
    S --> K[chunk<br/>600 est. tokens, 60 overlap]
    K --> B[Step 1: behaviours<br/>LLM, JSON schema]
    B --> Q{evidence quote<br/>in chunk?}
    Q -- no --> RJ[rejected, with reason]
    Q -- yes --> RT[retrieve top-10<br/>techniques per behaviour]
    AI[(ATT&CK index<br/>numpy .npz)] -.-> RT
    RT --> M[Step 2: mapping<br/>LLM, one call per behaviour]
    M --> V{validators<br/>candidate · exists · revoked→current<br/>deprecated · tactic · confidence}
    V -- fail --> RJ
    V -- ok --> D[merge by technique ID]
    D --> T[TTP list]
```

## Sequence: `forge extract` (M2)

```mermaid
sequenceDiagram
    actor U as User
    participant CLI as forge extract
    participant W as fetch / convert
    participant X as TTPExtractor
    participant R as AttackRetriever
    participant O as Ollama
    U->>CLI: forge extract URL
    CLI->>W: load_report(URL, limits)
    W-->>CLI: ReportText (format, text, sha256)
    CLI->>CLI: behaviour_text, chunk_text
    loop each chunk
        X->>O: /api/chat BehaviourAnswer schema (cached at temperature 0)
        O-->>X: behaviours with evidence quotes
        X->>R: candidates_many(behaviour + quote, k)
        R->>O: /api/embed (cached)
        R-->>X: candidates per behaviour
        loop each grounded behaviour
            X->>O: /api/chat MappingAnswer schema
            O-->>X: chosen technique(s), tactic, confidence
            X->>X: validate, keep or reject with reason
        end
    end
    X-->>CLI: ExtractionResult (TTPs, rejections)
    CLI-->>U: table or JSON
```

## Data flow: rule generation and static validation (M3)

```mermaid
flowchart LR
    T[TTP<br/>technique · tactic · behaviour] --> L{field dictionary<br/>for the log source?<br/>exact · platform · alias · only}
    L -- no --> SK[skipped]
    L -- yes --> RT[retrieve 3 SigmaHQ rules<br/>same log source, reference rule excluded]
    SI[(SigmaHQ index<br/>numpy .npz)] -.-> RT
    RT --> G[Generator<br/>LLM, RuleDraft JSON schema]
    FD[(Field dictionary)] -.allowed fields.-> G
    G --> Y[render YAML in code<br/>ruamel.yaml · id · date · author · status]
    Y --> V{sigma check · fields<br/>ATT&CK tags · IOC lint}
    V -- errors, ≤ 3 rounds --> RP[Repair turn<br/>previous draft + errors]
    RP --> Y
    V -- passed --> OUT[rule YAML]
    V -- still failing --> FAIL[reported, never emitted]
```

## Sequence: `forge generate` (M3)

```mermaid
sequenceDiagram
    actor U as User
    participant CLI as forge generate
    participant G as RuleGenerator
    participant R as SigmaRetriever
    participant O as Ollama
    participant V as RuleValidator
    U->>CLI: forge generate ttps.json
    loop each TTP with a field dictionary
        G->>R: examples(TTP text, log source, k)
        R->>O: /api/embed (cached)
        R-->>G: up to k SigmaHQ rules of that log source
        G->>O: /api/chat RuleDraft schema (cached at temperature 0)
        O-->>G: draft
        G->>G: render YAML
        G->>V: validate(rule, expected technique and tactic)
        V-->>G: findings
        opt errors and repairs left (≤ 3)
            G->>O: /api/chat: first turn, failed draft, errors
            O-->>G: corrected draft
            G->>V: validate again
        end
    end
    G-->>CLI: GenerationResult per TTP
    CLI-->>U: passing rules written to --out; failures listed (exit 1)
```

## Data flow: dynamic testing and repair (M4)

```mermaid
flowchart LR
    DS[(Event store<br/>labelled datasets)] --> SP[split by event time<br/>per dataset and label]
    SP --> DEV[dev half]
    SP --> HO[held-out half]
    T[Task TTP] --> G[Generator + static repair<br/>as in M3]
    G -- valid rule --> DT[DatasetScorer, dev<br/>TP · FP · FN · samples]
    DEV -.-> DT
    DT -- recall < 0.8 or FP > 0<br/>≤ 3 rounds --> DR[Dynamic repair turn<br/>counts + ≤ 5 FN + ≤ 5 FP dev events]
    DR --> G
    DT -- budget spent --> PR[leave out conditions that match<br/>no malicious dev event, test again]
    PR --> SEL
    DT -- passes --> SEL[select the valid attempt<br/>with the best dev F1]
    SEL --> HS[DatasetScorer, held-out<br/>built after the loop]
    HO -.-> HS
    HS --> R[single-shot · static · final<br/>held-out scores]
    G -. every attempt .-> RUNS[(runs.sqlite)]
    R -.-> RUNS
```

## Sequence: `forge bench detection` (M4)

```mermaid
sequenceDiagram
    participant CLI as forge bench detection
    participant ST as EventStore + split
    participant G as RuleGenerator
    participant O as Ollama
    participant D as dev DatasetScorer
    participant H as held-out DatasetScorer
    participant RS as RunStore
    CLI->>ST: split_table(table) once per table
    loop each task
        CLI->>D: bind to dataset, dev split
        CLI->>G: generate(TTP, dictionary, exclude reference, tester=D)
        G->>O: first draft and static repairs (cached as in M3)
        G->>D: test(valid rule)
        D-->>G: Score, ≤ 5 FN and FP dev samples
        opt fails the dev bar and repairs left (≤ 3)
            G->>O: first turn, tested draft, problems and samples
            O-->>G: repaired draft (validated, tested again)
        end
        G-->>CLI: attempts, selected final attempt
        CLI->>H: bind to dataset, held-out split
        CLI->>H: test(single-shot, static, final rules)
        CLI->>RS: record attempts and held-out scores
    end
    CLI->>CLI: summary, write bench/results/m4-detection-<model>.json
```

## Data flow: conversion, output and pull request (M5)

```mermaid
flowchart LR
    REP[Report URL / file] --> EX[extract TTPs]
    EX --> D{field dictionary<br/>for the log source?<br/>exact · platform · alias · only}
    D -- no --> NE[not emitted, with reason]
    D -- yes --> DS{labelled dataset<br/>same technique and table?}
    DS -- yes --> GD[generate + static repair<br/>+ dynamic repair on dev]
    DS -- no --> GS[generate + static repair<br/>untested]
    GD --> HO[held-out score]
    HO --> CV
    GS --> CV[convert: SPL, Lucene, ES-QL in process<br/>KQL via the toolchains/kusto sidecar]
    CV --> SM[test events from the event store]
    SM --> EM[emit: rules, tests, reports, run summary]
    EM --> PR[git branch, commit, push<br/>gh pr create with the score table]
```

## Sequence: `forge run --pr` (M5)

```mermaid
sequenceDiagram
    participant CLI as forge run --pr
    participant P as PullRequestPublisher
    participant X as Extractor
    participant DP as DetectionPipeline
    participant K as KQL sidecar (pySigma 1.x)
    participant G as git / gh
    CLI->>K: locate toolchains/kusto (fail fast if missing)
    CLI->>P: preflight()
    P->>G: rev-parse, diff --cached, gh auth status
    CLI->>X: fetch report, chunk, extract TTPs
    loop each TTP
        CLI->>DP: run(TTP)
        DP->>DP: generate (dev repair), held-out score
        DP->>K: kql_convert.py PIPELINE (rule on stdin)
        DP-->>CLI: RuleRecord or reason
    end
    CLI->>CLI: emit files and run summary
    CLI->>P: publish(branch, title, summary, files)
    P->>G: switch -c, add, commit, push -u origin, gh pr create (body on stdin)
    G-->>CLI: pull request URL
```

## Sequence: a run in the web UI (M7)

```mermaid
sequenceDiagram
    actor U as Browser on this machine
    participant S as Streamlit (127.0.0.1)
    participant A as forge/ui/app.py
    participant F as forge.flow
    participant R as RunStore
    U->>S: report URL, Run
    S->>A: re-run the script
    A->>F: run_report(source, model, converter, observer)
    F-->>A: RunEvent "N TTP(s) extracted"
    A-->>U: step line in the status box
    loop each TTP
        F->>R: record every attempt
        F-->>A: RunEvent with the TTPOutcome
        A-->>U: step line
    end
    F-->>A: RunResult
    A-->>U: rule, iterations with diffs, scores, conversions, test events
    U->>A: Write files / Download / Open a pull request
    A->>A: emit(), bundle(), PullRequestPublisher
```

## Trust boundaries

```mermaid
flowchart TB
    subgraph Host["Developer machine (trusted code)"]
        CLI[forge CLI and pipeline]
        UI[forge ui: Streamlit on 127.0.0.1]
        Cache[(LLM cache, SQLite runs)]
    end
    subgraph Local["Local services (semi-trusted)"]
        Ollama[Ollama server and models]
        Kusto[KQL sidecar, pinned pySigma 1.x env]
    end
    subgraph Remote["Your git remote (your credentials)"]
        GH[origin and GitHub via gh]
    end
    subgraph Ext["External content (untrusted data)"]
        Reports[Threat reports]
        Datasets[Attack datasets]
        Sigma[SigmaHQ rules]
        ATTACK
    end
    Reports -- http(s) only, size-, page- and time-bounded; parsed without scripts --> CLI
    ATTACK[ATT&CK STIX bundle] -- pinned release, SHA-256 verified --> CLI
    Datasets -- HTTPS, checksummed, parsed as data, never executed --> CLI
    Sigma -- pinned commit; YAML parsed with safe loaders and size caps --> CLI
    CLI -- HTTP, timeout, size cap --> Ollama
    Ollama -- schema-validated JSON --> CLI
    CLI --> Cache
    CLI -- argument list, rule on stdin, timeout, bounded JSON --> Kusto
    CLI -- new branch, only the written files, body on stdin --> GH
    UI -- same flow and checks as the CLI --> CLI
```

The browser talks to the UI over the loopback interface only; report and model text
is shown as plain text, never as Markdown or HTML.

The [threat model](threat-model.md) lists the assets, actors and mitigations for each
boundary.
