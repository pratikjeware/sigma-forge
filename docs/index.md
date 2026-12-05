# Sigma Forge

Sigma Forge turns a threat report into validated, multi-SIEM Sigma detections, and
measures whether the LLM got it right. It treats rule generation as an engineering
problem with an evaluation harness: static validation, replay against labelled attack
data, precision and recall on benign data, and an automatic repair loop.

!!! info "Project status: milestone M0 (Foundations) complete"
    The repository has its tooling, quality gates, CI, documentation site, a typed
    Ollama client with JSON-schema structured output, and a verified Sigma conversion
    toolchain. Pipeline stages (ingestion, generation, validation, execution) arrive in
    milestones M1 to M7. See the [backlog](backlog.md) and the [M0 report](milestones/M0.md).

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
