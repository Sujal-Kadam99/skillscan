# Changelog

All notable changes to skillscan are documented here. The format follows
Keep-a-Changelog; the project adheres to semantic versioning.

## Unreleased

### Fixed
- Locale-encoded I/O on Windows: `Path.write_text/read_text` and `subprocess.run(text=True)`
  default to the OS codec (cp1252), so writing a zero-width test fixture or reading back a
  report containing CJK rule text crashed only on Windows runners. Every text call in shipped
  code, tooling and tests now declares `encoding="utf-8"`, and
  `tests/test_repo_health.py` walks the AST to fail any future `write_text`/`read_text`/
  text-mode `subprocess.run` that omits it.
- CI matrix: current `ubuntu-latest` images no longer offer Python 3.9, so that leg is pinned
  to `ubuntu-22.04` (with the reason in a comment) instead of silently failing the promised
  support range; `action-smoke` gained `permissions: security-events: write`, which
  `upload-sarif` requires - the SARIF document itself validated fine.
- `skillscan-action/action.yml` had an invalid multi-line `description` (bare continuation
  lines), so GitHub could not parse the action and every `action-smoke` job failed before
  running a scan. `tests/test_repo_health.py` now parses every YAML file in the repo, checks
  the composite action's input declarations and step shape, and verifies workflows only call
  scripts that exist - the bad action.yml was confirmed to fail those tests.
- Windows CRLF ended up disabling anchored patterns (wrapped-base64 re-joining, suppression
  comments), because the scanner split lines on `\n` and left a trailing `\r`. Text is now
  normalised to `\n` on read, pinned by two CRLF regressions.
- `skillscan audit deps` mis-reported our own imports as third-party on Python 3.9, where
  `sys.stdlib_module_names` does not exist; the fallback now derives the list from
  `sysconfig`, with a hand-kept set as a last resort.
- `scripts/verify_readme.py` wrote its scratch module to a hard-coded `/tmp` path, which does
  not exist on Windows runners; it now uses `tempfile`.
- `tests/test_release_scripts.py` asserted an executable file mode that Windows does not
  record; the assertion is now platform-aware and still checks the mode set GitHub accepts.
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
- Test suite: 156 tests, including `tests/test_precision.py`, which pins 33
  real-world phrases that must not fire and 4 documented accepted false positives.
