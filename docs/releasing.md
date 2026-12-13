# Releasing

**Short path:** `GITHUB_ORG=<you> ./scripts/publish.sh` — it runs every gate below,
rewrites the repository URLs, commits, tags, creates the repository, pushes, and with
`--pypi` builds and uploads. It refuses to publish a repository whose documentation no
longer matches its measurements.

Manual sequence, if you would rather do it a step at a time:

1. Set the real repository URL everywhere (badges, action install example, pre-commit
   repo, issue links):

   ```bash
   python3 scripts/set_repo.py <org> [--name skillscan] --dry-run
   python3 scripts/set_repo.py <org>
   ```

2. Bump `version` in `pyproject.toml` **and** `__version__` in
   `src/skillscan/__init__.py` (they are not generated from one source on purpose —
   the package must be importable from a zip without a build step).
3. Move the `Unreleased` section of `CHANGELOG.md` under a dated heading.
4. Regenerate the artefacts the README shows:

   ```bash
   bash scripts/demo.sh
   python3 scripts/badge.py
   python3 -m pip install -e '.[media]' && python3 scripts/make_assets.py   # PNGs only
   ```

   `make_assets.py` needs Pillow from the optional `media` extra; CI never installs it and
   the image test skips, because regenerating README art is a release step, not a
   correctness check on the scanner. Re-run it whenever the measured numbers or rule
   counts quoted in `docs/media/hero.png` change.

5. Gate check:

   ```bash
   pytest -q
   python3 scripts/check_quality.py      # recall / noise thresholds
   python3 scripts/verify_readme.py      # README claims vs measured reality
   skillscan scan . --fail-on high --quiet
   ```

6. `python3 scripts/check_release.py` — blocks on placeholder URLs, on
   `pyproject` / `__version__` drift, and on a missing changelog section.
7. Build and publish:

   ```bash
   python3 -m build          # sdist + wheel
   twine upload dist/*       # PyPI; project name must be reserved first
   ```

8. Tag `vX.Y.Z`. Rule-id semantics: adding rules is a minor bump; **removing or
   redefining a rule id is a major bump**, because suppressions and CI gates are
   written against those ids.
