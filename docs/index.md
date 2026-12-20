# Sigma Forge

Sigma Forge turns a threat report into validated, multi-SIEM Sigma detections, and
measures whether the LLM got it right. It treats rule generation as an engineering
problem with an evaluation harness: static validation, replay against labelled attack
data, precision and recall on benign data, and an automatic repair loop.

!!! info "Project status: milestone M3 (Rule generation and static validation) built"
    M0 to M2 give the tooling, 46 labelled attack datasets with a SQLite Sigma executor,
    and report-to-TTP extraction (held-out F1 0.632). M3 generates Sigma rules from TTPs
    with a local model, validates them statically (pySigma, field dictionaries, ATT&CK
    tags) and repairs them; its acceptance run is pending. See the
    [backlog](backlog.md) and the [M3 report](milestones/M3.md).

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
