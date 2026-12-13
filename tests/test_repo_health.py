"""Structural checks on the repository files that CI and users parse.

The first published release shipped an action.yml whose multi-line `description` used bare
continuation lines, which is not valid YAML - so GitHub failed to load the action and every
action-smoke job died before running a single scan. Nothing in the Python test suite noticed,
because nothing read the YAML. These checks close that class of bug: any file the toolchain
parses must actually parse.
"""

from __future__ import annotations

import ast
import glob
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _yaml():
    return pytest.importorskip("yaml", reason="PyYAML is a dev extra")


def _files(*patterns):
    out = []
    for pattern in patterns:
        out.extend(glob.glob(os.path.join(ROOT, pattern), recursive=True))
    return sorted(p for p in out if "/fixtures/" not in p.replace(os.sep, "/"))


@pytest.mark.parametrize("path", _files("*.yml", "*.yaml", ".github/**/*.yml",
                                        "skillscan-action/*.yml"))
def test_yaml_files_parse(path):
    yaml = _yaml()
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    docs = list(yaml.safe_load_all(text))
    assert docs, "%s parsed to nothing" % path
    assert isinstance(docs[0], dict), "%s root is not a mapping" % path


def test_composite_action_declares_valid_inputs_and_steps():
    yaml = _yaml()
    with open(os.path.join(ROOT, "skillscan-action", "action.yml"), encoding="utf-8") as handle:
        action = yaml.safe_load(handle)
    assert action["name"] and action["description"]
    assert action["runs"]["using"] == "composite"
    inputs = action["inputs"]
    for name, spec in inputs.items():
        assert isinstance(spec, dict), "input %s is not a mapping" % name
        assert "description" in spec and "required" in spec, name
        # every input the steps reference must exist, or CI fails at expression time
    body = open(os.path.join(ROOT, "skillscan-action", "action.yml"), encoding="utf-8").read()
    for used in set(part for part in _referenced_inputs(body) ):
        assert used in inputs, "action.yml references inputs.%s which is not declared" % used
    for step in action["runs"]["steps"]:
        assert step.get("uses") or step.get("run"), step
        if step.get("run"):
            assert step.get("shell"), "run step without shell: %s" % step.get("name")


def _referenced_inputs(text):
    import re

    for match in re.finditer(r"inputs\.([A-Za-z0-9_-]+)", text):
        yield match.group(1)


def test_workflow_jobs_reference_existing_scripts():
    """Workflows must not invoke scripts that were renamed or deleted."""
    yaml = _yaml()
    path = os.path.join(ROOT, ".github", "workflows", "ci.yml")
    with open(path, encoding="utf-8") as handle:
        workflow = yaml.safe_load(handle)
    missing = []
    for job in workflow["jobs"].values():
        for step in job.get("steps", []):
            run = step.get("run", "") or ""
            for script in glob.glob(os.path.join(ROOT, "scripts", "*")):
                name = "scripts/" + os.path.basename(script)
                if name in run and not os.path.isfile(os.path.join(ROOT, name)):
                    missing.append(name)
            for token in run.split():
                if token.endswith(".py") and token.startswith("scripts/") \
                        and not os.path.isfile(os.path.join(ROOT, token)):
                    missing.append(token)
    assert not missing, "workflow runs absent scripts: %s" % sorted(set(missing))


def test_pre_commit_hook_ids_are_unique_and_have_entries():
    yaml = _yaml()
    with open(os.path.join(ROOT, ".pre-commit-hooks.yaml"), encoding="utf-8") as handle:
        hooks = yaml.safe_load(handle)
    ids = [h["id"] for h in hooks]
    assert len(ids) == len(set(ids)), ids
    for hook in hooks:
        assert hook["entry"].startswith("skillscan"), hook
        assert hook["language"] == "python", hook


def test_pyproject_declares_every_optional_extra_used_by_ci():
    """CI must not depend on an undeclared extra (Pillow once escaped this way)."""
    text = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    assert "[project.optional-dependencies]" in text
    for extra, needle in (("dev", "pytest"), ("media", "Pillow"), ("dev", "PyYAML")):
        block = text.split(extra + " = [", 1)[1].split("]", 1)[0]
        assert needle.lower() in block.lower(), (extra, needle)


def test_text_file_io_always_declares_an_encoding():
    """Windows defaults to cp1252, so a bare open(path, "w") cannot even write our
    Chinese rule text. Every text-mode open in shipped code and tooling must state
    encoding="utf-8" (binary and tempfile opens are exempt).
    """
    offenders = []
    tree = []
    for base in ("src/skillscan", "scripts"):
        for dirpath, dirnames, names in os.walk(os.path.join(ROOT, base)):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            tree += [os.path.join(dirpath, n) for n in names if n.endswith(".py")]
    for path in tree:
        text = open(path, encoding="utf-8").read()
        for node in ast.walk(ast.parse(text, filename=path)):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = getattr(func, "id", None) or getattr(func, "attr", None)
            if name != "open" or not node.args:
                continue
            mode = node.args[1].value if len(node.args) > 1 and isinstance(
                node.args[1], ast.Constant) else (
                next((k.value for k in node.keywords if k.arg == "mode"), "r"))
            if not isinstance(mode, str) or "b" in mode:
                continue  # binary reads/writes are encoding-free by design
            if "encoding" in {kw.arg for kw in node.keywords if kw.arg}:
                continue
            rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
            offenders.append("%s:%d open(..., %r)" % (rel, node.lineno, mode))
    assert offenders == [], "text-mode open() without encoding=...: " + ", ".join(offenders)


# Phrases the catalog is tested against, not paths this project opens: they must stay
# verbatim or the precision assertions stop meaning anything.
PATH_DATA_FILES = {"tests/test_precision.py"}


def test_no_hardcoded_posix_tmp_paths():
    """/tmp does not exist on Windows runners; use tempfile instead.

    Shipped code and tooling are checked; test *data* that quotes a POSIX path as a phrase
    under detection is exempt (listed in PATH_DATA_FILES), because rewriting it would test
    something other than the real-world string.
    """
    hits = []
    for base in ("src", "scripts", "tests", "docs", ".github"):
        for dirpath, dirnames, names in os.walk(os.path.join(ROOT, base)):
            dirnames[:] = [d for d in dirnames if d not in {"__pycache__", "fixtures", "media"}]
            for fname in names:
                if not fname.endswith((".py", ".yml", ".sh")):
                    continue
                path = os.path.join(dirpath, fname)
                rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
                if rel in PATH_DATA_FILES:
                    continue
                for lineno, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
                    if re.search("[\"']/tmp/", line):
                        hits.append("%s:%d" % (rel, lineno))
    assert hits == [], "hard-coded /tmp paths break Windows CI: " + ", ".join(hits)
