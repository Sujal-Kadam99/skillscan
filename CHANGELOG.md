# Changelog

All notable changes to skillscan are documented here. The format follows
Keep-a-Changelog; the project adheres to semantic versioning.

## Unreleased

### Fixed
- CI caught a sandbox-only false green: `scripts/make_assets.py` imports Pillow, which was
  not declared anywhere, so the suite passed locally and failed on every runner. Pillow is
  now the optional `media` extra, the image test skips when it is absent, and the script
  exits with an install hint instead of an ImportError traceback (it catches `ImportError`,
  not only `ModuleNotFoundError`, since stubbed installs raise the base class).

### Added
- Rule catalog: 59 rules across 12 categories (exfiltration, instruction-override,
  hidden-instruction, remote-execution, destructive, persistence,
  privilege-escalation, secret-access, obfuscation, supply-chain,
  social-engineering, metadata).
- Matchers: per-line regex, whole-text regex, invisible-character count,
  wrapped-base64-blob joining, and computed (virtual) bundle checks.
- Co-occurrence requirements (`requires`: `sink`, `sensitive`, `code-exec`, `secret`,
  or another rule id) so composite signals do not fire on a single keyword.
- Bundle discovery: nested `SKILL.md` / `AGENTS.md` trees, loose files with
  `--no-skill-md`-style fallback, ignore files and CLI excluding.
- Coverage warnings: symlinked bundle directories skipped by default are counted and
  reported instead of masquerading as a clean scan; `--follow-links` opts in.
- Reports: plain text, JSON, Markdown, self-contained HTML, SARIF 2.1.0.
- Risk score (0-100) and level per bundle; severity-weighted `top_rules`.
- Suppression: `skillscan:ignore <RULE-ID>`, `skillscan-ignore-next`,
  `skillscan:ignore-all` file waiver (waived files stay visible in the report),
  and `.skillscanignore` path globs.
- `skillscan rules` (text / JSON / Markdown) and `--rules-file` custom JSON rules.
- `skillscan benchmark` and `scripts/check_quality.py` as a CI regression gate on
  recall and noise; `scripts/badge.py` publishes the measured numbers.
- `skillscan demo`: generates a 260-bundle synthetic corpus and reports.
- Composite GitHub Action (`skillscan-action/`) with SARIF output, plus
  `.pre-commit-hooks.yaml`.
- Test suite: 141 tests, including `tests/test_precision.py`, which pins 33
  real-world phrases that must not fire and 4 documented accepted false positives.
