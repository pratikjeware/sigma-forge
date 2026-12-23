# Security policy

Sigma Forge is a security tool, so we take vulnerabilities in it seriously.

## Supported versions

Only the latest 1.x release receives fixes. They land on `main` and ship in the next
release; the 0.x milestones are not maintained.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub's
[private vulnerability reporting](https://github.com/pratikjeware/sigma-forge/security/advisories/new)
("Report a vulnerability" on the Security tab). Include:

- affected version or commit, and your environment;
- steps to reproduce, ideally with a minimal, defanged sample;
- the impact you expect (for example prompt injection leading to a rule that
  suppresses detections, path traversal in emitted files, secret exposure).

You can expect an acknowledgement within 7 days and a status update within 30 days.
We will credit reporters in the release notes unless you prefer otherwise.

## Scope

In scope: code in this repository, its CI workflows and its default configuration.
Out of scope: vulnerabilities in Ollama, model weights, third-party SIEMs, or public
datasets themselves (report those upstream). See the
[threat model](docs/threat-model.md) for the assumptions we make.

## Handling samples

Never send live malware or real credentials. Use defanged indicators and canary values.
