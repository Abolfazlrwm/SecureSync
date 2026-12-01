# Scripts

Small operational scripts that don't belong in `Makefile` targets directly
(either because they're multi-step, or because `make` isn't installed on
every contributor's machine, e.g. some Windows setups).

Every script here must be **idempotent** and **safe to
re-run** — none of them should assume a pristine environment.

- `extract_release_notes.py` — prints one version's section from
  `CHANGELOG.md` for use as GitHub release notes. Used by the Release
  workflow; exits non-zero when the changelog has no section for the
  version, which the workflow treats as "fall back to generated notes".
  Run it as `python scripts/extract_release_notes.py 1.8.0 [CHANGELOG.md]`.
