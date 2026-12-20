# Threat model

Sigma Forge processes attacker-written text and attack telemetry and feeds it to an
LLM. It must not introduce the vulnerabilities it studies. This model covers the
system as designed; mitigations marked **M0** to **M3** are implemented now, the rest are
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
| Prompt injection in a report steers extraction or rule logic | Tampering | Report text → prompts | Structured JSON output validated by pydantic (**M0** client); both extraction prompts mark the report as untrusted data, placeholders are filled in one pass so report text cannot expand another placeholder, every behaviour's evidence quote must occur in the chunk, and only retrieved candidates that pass the ATT&CK validators become TTPs (**M2**); the generator prompt marks the TTP as untrusted, the model fills a bounded `RuleDraft` schema with a fixed modifier list, the log source, ID and metadata are set by code, and a rule is written only if `sigma check`, the field dictionary and the ATT&CK tag validators all pass (**M3**); human review of every PR |
| Generated rule is valid but useless (indicator-only, or tags for the wrong technique) | Tampering | Generator output | IOC-only lint warns on rules made only of hashes and IPs; the tag validator requires the TTP's technique and tactic and rejects revoked, deprecated and inconsistent tags (**M3**); dynamic scoring on labelled data (M4) |
| Malicious or oversized SigmaHQ rule file | Denial of service | SigmaHQ checkout | Pinned commit; rules parsed with PyYAML safe loaders, files over 256 KiB skipped, rule text truncated before embedding and prompting (**M3**) |
| pySigma downloads ATT&CK or D3FEND data at run time (unpinned, network) | Tampering | `sigma check` | ATT&CK read from the pinned, checksummed bundle via `mitre_attack.set_url()`; D3FEND validator disabled (**M3**, ADR 0015) |
| Injection in dataset events (FP/FN samples) steers repair | Tampering | Dataset → repair prompt | At most five FN and five FP samples, only the log source's dictionary fields, 200 characters per value and 1,500 per event; the prompt marks them as data and forbids matching event-unique values; the repaired rule is validated and tested again, and the final rule is chosen by dev F1, so a steered repair that scores worse is dropped; held-out scoring the loop never sees, asserted by a canary test (**M4**, ADR 0018) |
| Benchmark overfits the evaluation data through the repair loop | Repudiation | Repair loop | Dev/held-out split by event time; the loop holds only a dev-bound scorer, the held-out scorer is created after it ends; reported numbers are held-out only (**M4**) |
| Oversized or endless model output exhausts memory | Denial of service | Ollama responses | Hard response size cap and per-request timeout (**M0**, `FORGE_LLM_MAX_RESPONSE_BYTES`, `FORGE_LLM_TIMEOUT_S`) |
| Malformed model output flows downstream | Tampering | Ollama responses | Schema validation with `LLMSchemaError` (**M0**) |
| Malicious PDF/HTML exploits a parser | Elevation of privilege | Ingestion | 20 MiB size cap enforced while streaming, 300-page PDF limit; HTML parsed by trafilatura/lxml without running scripts; PDFs parsed by PDFium (pypdfium2 wheels built without V8/XFA, so embedded JavaScript cannot run); no AGPL or unmaintained parser (**M2**, ADR 0010) |
| Report URL fetches something other than a web page | Information disclosure | `forge extract URL` | Only `http`/`https` schemes, timeout, at most 5 redirects, size cap (**M2**). The CLI can reach private addresses the user can reach; acceptable for a local tool run by its user, a hosted deployment needs an egress allow-list |
| Swapped ATT&CK bundle changes validator decisions | Tampering | `forge attack download` | Pinned release URL, size and SHA-256, verified before the file is moved into place; the vector index records the corpus version and a hash of its documents and is refused if they differ (**M2**) |
| Changed or tampered gold-set report alters benchmark numbers | Tampering | Gold snapshots | Immutable Internet Archive snapshots pinned by SHA-256, verified on download and on every cache read (**M2**) |
| Malicious index file executes code on load | Elevation of privilege | `.npz` index | `numpy.load(..., allow_pickle=False)` (**M2**) |
| Executing attack samples on the host | Elevation of privilege | Datasets | Datasets are text telemetry parsed as XML/JSON data only, never executed (**M1**); Atomic Red Team runs only in a disposable VM (AGENTS.md A.6) |
| Tampered or swapped dataset file changes results | Tampering | Dataset download | Pinned source commit, HTTPS to allow-listed hosts only, SHA-256 and size from the upstream LFS pointer verified before the file is moved into place (**M1**) |
| Malicious XML (entity expansion, external entities) in a dataset | Denial of service / Information disclosure | Event parser | `defusedxml` with DTDs forbidden (**M1**) |
| Oversized or deeply nested dataset exhausts memory or disk | Denial of service | Download, parser, loader | Download capped at the declared size; 4 MiB per line/event, 32 nesting levels, 256 MiB per record file, 2,000,000 events per file, 1,900 columns per table, 1 MiB manifest and rule files (**M1**) |
| Event field names inject SQL or overwrite bookkeeping columns | Tampering | Loader | Identifiers quoted by `quote_identifier()` (NUL rejected), all values bound as parameters, `_`-prefixed field names rejected (**M1**, issue #9) |
| Path traversal via manifest paths or ids | Tampering | Manifest | Ids are slugs, paths reject `.`/`..` segments, files are written as `<id>.log`/`.json` inside `FORGE_DATASETS_DIR` (**M1**) |
| Third-party cross-check tool runs with project credentials | Elevation of privilege | Zircolite | Out-of-tree checkout pinned by commit, own environment, run without a shell on local files only; never part of the package (**M1**, ADR 0009) |
| Path traversal via model-chosen filenames | Tampering | Emitter | `forge generate` names files from a slug of the title (`[a-z0-9_]`, 80 characters) inside `--out` (**M3**); `forge run` builds every path from slugs of the tactic and title and the rule's UUID (checked), and never overwrites an existing rule file (**M5**, ADR 0021); cache keys are hex-only and validated (**M0**) |
| Report or model text renders as active Markdown/HTML in the PR or report | Tampering / Spoofing | Emitted reports, PR body | Titles, quotes, behaviours and backend messages escaped for Markdown and bounded in length; rules and queries in code fences longer than any backtick run they contain (**M5**) |
| Command injection through git, gh or the KQL sidecar | Elevation of privilege | `forge.proc` | Programs are absolute paths resolved once; arguments are lists, never a shell; the PR body and the rule go through stdin; branch names are slugs; timeouts and a 4 MiB output cap (**M5**, issue #9) |
| `forge run --pr` commits or pushes more than its own output | Tampering | Pull request workflow | Refuses to start when anything is staged; adds exactly the written files (each checked to be inside the repository); creates a new branch, never force-pushes or pushes to an existing branch; human review of the PR (**M5**, ADR 0021) |
| KQL sidecar environment drifts or is tampered with | Tampering | `toolchains/kusto` | Separate hashed `uv.lock`, Dependabot and pip-audit in CI, unmodified released backend; answers parsed as bounded JSON and anything unexpected is an error (**M5**, ADR 0020) |
| Secrets committed to git | Information disclosure | Contributors | `.env` git-ignored, `.env.example` only, gitleaks in pre-commit and CI (**M0**) |
| Compromised dependency or CI action | Tampering | Supply chain | `uv.lock` pinning, `pip-audit`, actions pinned by commit SHA, Dependabot (**M0**) |
| A prompt change merged without being evaluated | Tampering | Prompt templates | The promptfoo suite records a baseline run (refused if a case that passed before now fails) with a SHA-256 of every prompt file; CI fails when a prompt differs from that record (**M6**, ADR 0023). Benchmark tables in the README are generated from result files and checked by `forge bench report --check` |
| Cache poisoning alters benchmark results | Repudiation / Tampering | `.forge-cache/` | Cache is local and git-ignored; committed benchmark inputs are reviewed; entries are re-validated against schemas on read (**M0**) |
| The web UI is reached from another machine and used to fetch URLs, run the model, write files or open pull requests with the user's `gh` sign-in | Spoofing / Elevation of privilege | `forge ui` | Bound to `127.0.0.1`, not configurable; Streamlit XSRF protection and CORS checks on, usage statistics off, file watcher off (**M7**, ADR 0024). Hosting it needs authentication and an egress allow-list first |
| Report or model text renders as Markdown in the UI (remote image beacons, misleading links, fake headings) | Tampering / Information disclosure | Web UI | Untrusted text goes to code, text, JSON and table elements only; labels and alerts get it through `plain()`, which escapes every Markdown, emoji and colour character; a test checks every Markdown-rendering call in the app (**M7**) |
| The UI's run browser changes or corrupts the run database | Tampering | `FORGE_RUNS_DB` | Opened with a SQLite `mode=ro` connection; nothing is created when the file is missing (**M7**) |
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
