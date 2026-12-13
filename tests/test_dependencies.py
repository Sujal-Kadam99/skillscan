"""The zero-runtime-dependency promise, enforced instead of asserted.

Documentation copy goes stale the moment someone adds `import requests` to a
convenience helper. That would silently invalidate the project's central claim, so the
claim lives here as a test and in `scripts/check_quality.py` rather than only in prose.
"""

from __future__ import annotations

import ast
import os
import sys

import pytest

from skillscan.selfcheck import (
    LOCAL_PACKAGES,
    STDLIB_39,
    imported_modules,
    package_root,
    third_party_imports,
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_shipped_package_imports_only_the_standard_library():
    offenders = third_party_imports()
    assert offenders == {}, (
        "skillscan must stay dependency-free; add the tool to the dev extra instead. "
        "Offending imports: %s" % offenders
    )


def test_stdlib_reference_list_covers_every_import_we_actually_use():
    used = set(imported_modules(package_root()))
    assert used, "no imports discovered - the walker is broken"
    unknown = used - STDLIB_39 - LOCAL_PACKAGES
    assert not unknown, "imports not classified as stdlib: %s" % sorted(unknown)


def test_no_network_or_execution_primitives_in_the_package():
    """Offline and read-only are product requirements, not implementation details."""
    banned = {
        "socket", "ssl", "http", "urllib", "httpx", "requests", "subprocess",
        "multiprocessing", "asyncio", "telnetlib", "ftplib", "smtplib",
    }
    used = set(imported_modules(package_root()))
    assert not (used & banned), "package imports network/exec primitives: %s" % sorted(used & banned)
    offenders = []
    for path in (os.path.join(dirpath, name) for dirpath, _d, names in os.walk(package_root())
                 for name in names if name.endswith(".py")):
        tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = getattr(func, "attr", None) or getattr(func, "id", "")
                if name in {"system", "popen", "execv", "execve", "spawn", "urlopen"}:
                    offenders.append("%s:%d %s()" % (os.path.basename(path), node.lineno, name))
    assert offenders == [], "the scanner must never execute anything: %s" % offenders


def test_audit_command_reports_zero_dependencies_and_exits_clean(capsys):
    from skillscan.cli import main

    assert main(["audit", "deps"]) == 0
    out = capsys.readouterr().out
    assert "claim holds" in out


def test_dev_extras_do_not_leak_into_runtime():
    pyproject = os.path.join(REPO, "pyproject.toml")
    if not os.path.isfile(pyproject):  # installed-wheel context
        pytest.skip("pyproject.toml is not shipped")
    text = open(pyproject, encoding="utf-8").read()
    assert "dependencies = []" in text.replace(" ", "").replace("\n", "") or "dependencies = []" in text
    assert "[project.optional-dependencies]" in text


def test_package_avoids_modules_missing_from_the_py39_fallback():
    """`sys.stdlib_module_names` is 3.10+, so the fallback set is what protects old Pythons.

    Depending on fewer stdlib modules there means less that can differ between versions: the
    scanner needs no unicode database, only a fixed control-character set.
"""
    used = set(imported_modules(package_root()))
    assert "unicodedata" not in used, "prefer a fixed character set over unicodedata"
    assert not (used - STDLIB_39 - LOCAL_PACKAGES), sorted(used - STDLIB_39 - LOCAL_PACKAGES)
