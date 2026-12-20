# 0015. `sigma check` in process, offline, on the pinned ATT&CK release

- Status: Accepted
- Date: 2026-12-20

## Context

The project gate says every generated rule must pass `sigma check` before it is
emitted, and the M0 backlog notes that `sigma check` downloads MITRE data at run time,
which breaks offline use and reproducible CI.

Read in pySigma 2.4.0 and sigma-cli 4.1.2 (`sigma/cli/check.py`): `sigma check` loads
rules with pySigma, reports parse and condition errors, then runs every installed
validator. By default issues do not fail the command; SigmaHQ's CI runs it with
`--fail-on-issues` and `tests/sigma_cli_conf.yml`, which enables all validators except
`tlptag` and `tlpv1_tag`. pySigma's ATT&CK validator loads data lazily from GitHub
(`sigma.data.mitre_attack`), and its documented `set_url()` accepts a local file. The
D3FEND tag validator downloads D3FEND data on the first tag it sees, whatever its
namespace.

## Decision

- Run the checks in process (`forge.validate.schema.SigmaChecker`) instead of a
  `sigma-cli` subprocess: same library, same validators, structured results, no extra
  runtime dependency (sigma-cli stays a toolchain-group tool).
- Treat every parse error, condition error and validator issue as a blocking finding,
  matching SigmaHQ's `--fail-on-issues`.
- Run all validators discovered by pySigma's plugin mechanism except `tlptag` and
  `tlpv1_tag` (SigmaHQ's exclusions) and `d3_fendtag`: generated rules may only carry
  ATT&CK tags (the tag validator rejects other namespaces), so D3FEND checks could never
  report anything and would only trigger a download.
- Point pySigma at the pinned ATT&CK bundle from `forge attack download` with
  `mitre_attack.set_url()`, caching under `FORGE_PYSIGMA_CACHE_DIR`. The check is then
  offline and uses the same ATT&CK release (19.2) as Sigma Forge's own tag validator.
- Each rule gets fresh validator instances, so cross-rule state (duplicate titles, ID
  uniqueness) from one benchmark task cannot fail another.

## Consequences

- `forge validate` and the generator work without network access once the bundle is
  downloaded; tests use a synthetic bundle.
- pySigma's ATT&CK source is module-level state; Sigma Forge only ever sets it to the
  pinned bundle.
- Installing a pySigma validator plugin (for example `pySigma-validators-sigmahq`) adds
  its checks automatically, as it would for `sigma check`.
