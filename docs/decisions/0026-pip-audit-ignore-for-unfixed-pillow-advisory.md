# 0026. Ignore one unfixed Pillow advisory in pip-audit until a fix ships

- Status: Accepted
- Date: 2026-12-22
- Tracking issue: [#30](https://github.com/pratikjeware/sigma-forge/issues/30)

## Context

On 2026-12-22 `pip-audit` began reporting CVE-2026-137940 (GHSA-rr9w-vmjp-9cg9) in
pillow 13.0.0. That is the latest release, and the advisory lists no fixed version.
`pip-audit --strict` fails the security gate for every branch, `main` included. The
lockfile can't be bumped to a fix that doesn't exist.

The advisory covers ImageMath's integer divide and modulo, which overflow on
`INT32_MIN / -1` and crash the process. Pillow is only a transitive dependency of
Sigma Forge:

- It comes in through matplotlib (the Sigma-Bench SVG charts) and streamlit (the
  optional UI).
- Neither `forge/` nor `tests/` imports PIL.
- Neither of those packages uses `ImageMath`.
- Sigma Forge never decodes untrusted images.

## Decision

The main `pip-audit` step in CI and the command in `docs/development.md` pass
`--ignore-vuln CVE-2026-137940` for this one advisory ID. The CI line carries a comment
that links issue #30. The KQL sidecar's lockfile has no Pillow, so its step gets no
ignore. The gate stays strict for every other advisory and package.

## Consequences

- The security gate passes again. Any new advisory, including another one in Pillow,
  still fails it.
- The ignore is temporary by construction. When Pillow publishes a fixed release,
  `uv.lock` is bumped, the ignore and this exception are removed, and issue #30 is
  closed. Dependabot raises the bump.
- If Sigma Forge starts to process images, or to use `ImageMath`, this decision has to
  be revisited first.
