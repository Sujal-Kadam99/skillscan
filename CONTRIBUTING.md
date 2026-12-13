# Contributing

Short version: rules are a security policy, so the bar for a rule is evidence, not
taste. The most valuable contributions are a **corpus sample plus a rule that catches
it**, or a **precision regression test for a false positive you hit in real life**.

## Layout

```
src/skillscan/{scanner,report,cli,rules}.py   engine, output, CLI, catalog framework
src/skillscan/catalog/<group>.py              rules by category, declarative only
src/skillscan/checks.py                       computed checks regex cannot express
src/skillscan/demo.py                          synthetic 260-bundle demo corpus
tests/fixtures/{malicious,benign}/            labelled corpus used by CI + badges
scripts/                                      make_fixtures.py, badge.py, check_quality.py, demo.sh
```

## Development setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
pytest
python3 scripts/check_quality.py     # the recall/noise gate CI runs
skillscan scan . --fail-on high      # the project must pass its own scan
```

## Adding a rule

1. Pick the category module in `src/skillscan/catalog/` (or add one and register it
   in `catalog/__init__.py`).
2. Write the `Rule`: `id` (`XXX-NNN`, stable forever — people suppress and link by
   id), severity, **and** the four human fields `title`/`why`/`fix` plus their
   `_zh` counterparts. A rule nobody can explain is a rule reviewers will disable.
3. Prefer `requires=("sink",)`-style co-occurrence over a single keyword, and
   `dedupe="file"` when repetition inside one file is not extra evidence.
4. Add a fixture bundle under `tests/fixtures/malicious/<name>/` that the rule must
   catch. Payloads must be **inert**: use `.invalid` / `example` hosts and
   display-only decoded strings.
5. Add the phrase that used to false-positive to `tests/test_precision.py`. If it is
   a false positive you decide to keep, add it to `KNOWN_FALSE_POSITIVES` with the
   rule ids and the reason.
6. Run `bash scripts/demo.sh` to regenerate `docs/rules.md`, `docs/benchmark.txt` and
   the badges, and mention the before/after recall and noise numbers in the PR.

Rules must not: execute bundle content, call the network, depend on a model, or
shrink the corpus. All three quality gates are in CI: `pytest`,
`scripts/check_quality.py`, and the self-scan.

## Style

`ruff check .` with the configured line length; standard library only (that is a
feature, please keep it). Comments explain *why*, especially around ignore lists and
severity choices.

## Pull requests

Keep them focused: one rule family, one output-format change, or one engine fix.
Include the measured effect on the corpus, not just the new rule.
