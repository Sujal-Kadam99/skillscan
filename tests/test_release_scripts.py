"""The release and documentation scripts are part of the product surface.

They are what keeps the README honest, so they need tests too: a verifier that
silently stops checking is worse than no verifier, because it manufactures
confidence. Every script here takes `--root`, which is what makes them testable
against a scratch project instead of only against this repository.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")


def run(script: str, *args: str, cwd: str = ROOT) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    return subprocess.run(
        [sys.executable, os.path.join(SCRIPTS, script), *args],
        cwd=cwd, capture_output=True, text=True, env=env, timeout=900,
    )


def make_project(tmp_path, version="1.2.3", init_version=None, readme="# x\n",
                 changelog=None, pyproject_extra=""):
    if changelog is None:
        changelog = "## %s\n" % version
    """A minimal tree that check_release/set_repo can operate on in isolation."""
    pkg = tmp_path / "pkg"
    (pkg / "src" / "skillscan").mkdir(parents=True)
    (pkg / "pyproject.toml").write_text(
        'name = "x"\nversion = "%s"%s\n' % (version, pyproject_extra), encoding="utf-8")
    (pkg / "src" / "skillscan" / "__init__.py").write_text(
        '__version__ = "%s"\n' % (init_version or version), encoding="utf-8")
    (pkg / "README.md").write_text(readme, encoding="utf-8")
    if changelog is not None:
        (pkg / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    return pkg


# ----------------------------------------------------------- check_release.py


def test_check_release_passes_on_a_clean_project(tmp_path):
    pkg = make_project(tmp_path, readme="# x\n\nhttps://github.com/me/x\n")
    proc = run("check_release.py", "--root", str(pkg))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "OK" in proc.stdout


def test_check_release_blocks_placeholder_urls(tmp_path):
    pkg = make_project(tmp_path, readme="# x\n\nhttps://github.com/OWNER/skillscan\n")
    proc = run("check_release.py", "--root", str(pkg))
    assert proc.returncode == 1
    assert "placeholder text" in proc.stdout


def test_check_release_blocks_version_drift_between_metadata_and_cli(tmp_path):
    pkg = make_project(tmp_path, version="1.0.0", init_version="0.9.0",
                       changelog="## 1.0.0\n")
    proc = run("check_release.py", "--root", str(pkg))
    assert proc.returncode == 1
    assert "__version__" in proc.stdout


def test_check_release_blocks_missing_changelog_section(tmp_path):
    pkg = make_project(tmp_path, version="2.0.0", changelog="## 1.0.0\n")
    proc = run("check_release.py", "--root", str(pkg))
    assert proc.returncode == 1
    assert "changelog" in proc.stdout.lower()


def test_check_release_honours_expected_version_flag(tmp_path):
    pkg = make_project(tmp_path, version="1.2.3", changelog="## 1.2.3\n")
    ok = run("check_release.py", "--root", str(pkg), "--version", "1.2.3")
    bad = run("check_release.py", "--root", str(pkg), "--version", "9.9.9")
    assert ok.returncode == 0
    assert bad.returncode == 1 and "expected 9.9.9" in bad.stdout


def test_this_repository_passes_the_release_gate():
    """The repo itself must satisfy `check_release` (after URLs point at the real org).

    State-aware: before the URL rewrite it must fail *only* on placeholder text; after
    `set_repo.py <org>` has run it must pass outright. Either way there must be no other
    class of blocker - version drift, missing changelog, broken references are release bugs.
    """
    proc = run("check_release.py")
    issues = [l for l in proc.stdout.splitlines() if l.startswith(" ! ")]
    if proc.returncode != 0:
        assert issues, "the gate reported no issue but still failed - checker is broken"
        assert all("placeholder text" in line for line in issues), proc.stdout
    else:
        assert "OK" in proc.stdout
        # and the rewrite must actually have happened before a public release
        readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
        assert "github.com/OWNER/" not in readme


# ------------------------------------------------------------------ set_repo.py


def test_set_repo_rewrites_urls_and_is_idempotent(tmp_path):
    pkg = make_project(tmp_path, readme="clone https://github.com/OWNER/skillscan.git\n")
    first = run("set_repo.py", "acme", "--root", str(pkg))
    assert first.returncode == 0 and "1 file(s) to update" in first.stdout
    text = (pkg / "README.md").read_text()
    assert "OWNER" not in text and "github.com/acme/skillscan" in text
    second = run("set_repo.py", "acme", "--root", str(pkg))
    assert "0 file(s) to update" in second.stdout


def test_set_repo_dry_run_writes_nothing(tmp_path):
    pkg = make_project(tmp_path, readme="https://github.com/OWNER/skillscan\n")
    out = run("set_repo.py", "acme", "--dry-run", "--root", str(pkg)).stdout
    assert "dry-run" in out
    assert "OWNER" in (pkg / "README.md").read_text()


def test_set_repo_respects_a_custom_project_name(tmp_path):
    pkg = make_project(tmp_path, readme="https://github.com/OWNER/other-tool\n")
    run("set_repo.py", "acme", "--name", "other-tool", "--root", str(pkg))
    assert "github.com/acme/other-tool" in (pkg / "README.md").read_text()


# -------------------------------------------------------------- verify_readme.py


def test_verify_readme_passes_here_and_reports_measured_numbers():
    proc = run("verify_readme.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    header = proc.stdout.splitlines()[0]
    facts = dict(re.findall(r"(\w+)=([\d.]+)", header))
    assert int(facts["rules"]) >= 50 and int(facts["categories"]) == 12
    assert float(facts["recall"]) == 100.0 and float(facts["noise"]) == 0.0
    assert int(facts["tests"]) >= 111
    assert "check out" in proc.stdout


def test_verify_readme_catches_stale_numbers(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "README.md").write_text(
        "# x\n\n111 rules, 3 categories\n\n"
        "malicious samples  3/3 detected at high+  = 33.0% recall\n", encoding="utf-8")
    proc = run("verify_readme.py", "--root", str(pkg))
    assert proc.returncode == 1
    out = proc.stdout + proc.stderr
    assert "benchmark block" in out or "rule count" in out


def test_verify_readme_catches_broken_links_and_bad_python(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "docs").mkdir()
    (pkg / "README.md").write_text(
        "# x\n\n59 rules, 12 categories\n\n[docs](docs/nope.md)  [ #no-such-anchor ](#x)\n"
        "malicious samples  8/8 detected at high+  = 100.0% recall\n"
        "benign samples     0/9 flagged at high+   = 0.0% false-positive rate\n"
        "rules exercised by the corpus: 26 of 59\n\n"
        "```python\nimport skillscan\nskillscan.no_such_symbol()\n```\n\n"
        "```bash\npytest  # 129 tests\n```\n", encoding="utf-8")
    proc = run("verify_readme.py", "--readme", str(pkg / "README.md"), "--root", ROOT,
                 )
    # python blocks only execute under --run-commands; ask for it here
    proc = run("verify_readme.py", "--readme", str(pkg / "README.md"), "--root", ROOT)
    assert proc.returncode == 1
    out = proc.stdout + proc.stderr
    assert "missing local file" in out
    assert "python block failed" in out


def test_verify_readme_flags_unparseable_cli_examples(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "README.md").write_text(
        "# x\n\n59 rules, 12 categories\n"
        "malicious samples  8/8 detected at high+  = 100.0% recall\n"
        "benign samples     0/9 flagged at high+   = 0.0% false-positive rate\n"
        "rules exercised by the corpus: 26 of 59\n\n"
        "```bash\nskillscan scan ./x --nonsense-flag\n```\n", encoding="utf-8")
    proc = run("verify_readme.py", "--readme", str(pkg / "README.md"), "--root", ROOT)
    assert proc.returncode == 1
    assert "does not parse" in proc.stdout + proc.stderr


def test_verify_readme_run_commands_flag_executes_examples():
    proc = run("verify_readme.py", "--run-commands")
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]


# ---------------------------------------------------------------- badge / assets


def test_badges_are_generated_from_the_measured_benchmark():
    proc = run("badge.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for name, label in (("badge-recall.json", "detection"), ("badge-noise.json", "false positives")):
        with open(os.path.join(ROOT, "docs", name), encoding="utf-8") as handle:
            data = json.load(handle)
        assert data["schemaVersion"] == 1 and data["label"] == label
        assert data["color"] in {"brightgreen", "orange", "red"}
        assert "%" in data["message"]
    assert "rules exercised" in proc.stdout


def test_make_assets_writes_every_image_the_readme_embeds():
    proc = run("make_assets.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    md = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    referenced = set(re.findall(r"docs/media/([\w-]+\.png)", md))
    assert referenced, "the README should embed the generated images"
    for name in referenced:
        path = os.path.join(ROOT, "docs", "media", name)
        assert os.path.isfile(path), name
        assert os.path.getsize(path) > 8192, "%s looks empty" % name


def test_scripts_run_from_any_cwd_with_pythonpath_only(tmp_path):
    code = ("import sys; sys.path.insert(0, %r); "
            "import check_release, verify_readme, set_repo, badge; print('ok')" % SCRIPTS)
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(tmp_path),
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
