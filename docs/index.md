# Sigma Forge

Sigma Forge turns a threat report into validated, multi-SIEM Sigma detections, and
measures whether the LLM got it right. It treats rule generation as an engineering
problem with an evaluation harness: static validation, replay against labelled attack
data, precision and recall on benign data, and an automatic repair loop.

!!! info "Project status: version 1.0.0"
    M0 to M2 give the tooling, 46 labelled attack datasets with a SQLite Sigma executor,
    and report-to-TTP extraction (held-out F1 0.632). M3 generates Sigma rules from TTPs
    with a local model, validates them statically and repairs them; M4 tests each rule
    on the dev half of its dataset, repairs it and scores it on the held-out half; M5
    converts rules to SPL, Lucene, ES|QL and KQL and opens a pull request; M6 is the
    Sigma-Bench ablation grid; M7 adds a local web UI (`forge ui`). The best
    model writes rules with a mean held-out F1 of 0.635, against 0.919 for the SigmaHQ
    reference rules. Results: [M6 report](milestones/M6.md); open work:
    [backlog](backlog.md).

## Where to start

| You want to | Read |
|---|---|
| Understand the idea and the plan | [Design](design.md) |
| See how the pieces fit | [Architecture](architecture.md) |
| Install and run the CLI | [Installation](installation.md), then [Usage](usage.md) |
| Change settings | [Configuration](configuration.md) |
| Contribute code | [Development](development.md) |
| Understand the security posture | [Threat model](threat-model.md) |
| See why things are the way they are | [Decisions](decisions/index.md) |
