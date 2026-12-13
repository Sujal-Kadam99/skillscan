"""Self-checks over this project's own source.

skillscan advertises **zero runtime dependencies**, and README copy that is
verified by CI instead of by a human remembering to check stays true. That claim is
worth enforcing in code, so a future PR that adds `import requests` fails the build
rather than quietly invalidating the headline of the documentation.
"""

from __future__ import annotations

import ast
import json
import os
import sys
from typing import Dict, List, Optional, Set

def _stdlib_names() -> set:
    """Top-level stdlib module names.

    ``sys.stdlib_module_names`` is Python 3.10+; on 3.9 (and on builds that hide it) fall
    back to listing the stdlib directory, then to a hand-kept set. Without this, `audit deps`
    reported our own stdlib imports as third-party on 3.9 and failed CI.
    """
    names = set(getattr(sys, "stdlib_module_names", ()))
    if names:
        return names
    import sysconfig

    stdlib = sysconfig.get_paths().get("stdlib") or ""
    if stdlib and os.path.isdir(stdlib):
        for entry in os.listdir(stdlib):
            stem = entry.split(".")[0]
            if entry.endswith((".py", ".pyc")):
                names.add(stem)
            elif entry.endswith((".so", ".dylib")):
                names.add(stem.split(".")[0])
        for entry in os.listdir(stdlib):
            full = os.path.join(stdlib, entry)
            if os.path.isdir(full) and os.path.isfile(
                    os.path.join(full, "__init__.py")):
                names.add(entry)
    names |= {"abc", "argparse", "ast", "base64", "collections", "dataclasses", "enum",
              "fnmatch", "json", "os", "posixpath", "re", "sched", "shutil", "sitecustomize",
              "stat", "sys", "sysconfig", "tempfile", "time", "types", "typing", "unittest",
              "urllib", "warnings", "email", "http", "importlib", "logging", "multiprocessing",
              "subprocess", "socket", "ssl", "asyncio", "pathlib", "zipfile", "csv", "html"}
    names |= set(sys.builtin_module_names)
    return names


STDLIB_39 = _stdlib_names()
LOCAL_PACKAGES = {"skillscan"}


def _iter_python(package_root: str):
    for dirpath, dirnames, filenames in os.walk(package_root):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for name in sorted(filenames):
            if name.endswith(".py"):
                yield os.path.join(dirpath, name)


def imported_modules(package_root: str) -> Dict[str, List[str]]:
    """Map top-level imported module name -> files that import it."""
    found: Dict[str, Set[str]] = {}
    for path in _iter_python(package_root):
        with open(path, "r", encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), filename=path)
        for node in ast.walk(tree):
            names: List[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module.split(".")[0]]
            for name in names:
                found.setdefault(name, set()).add(os.path.relpath(path, package_root))
    return {name: sorted(files) for name, files in found.items()}


def audit_dependencies(what: str = "deps", fmt: str = "text") -> int:
    if what != "deps":  # pragma: no cover - argparse restricts the choices
        print("audit: unknown target %r" % what, file=sys.stderr)
        return 1
    here = os.path.dirname(os.path.abspath(__file__))
    modules = imported_modules(here)
    third_party = {
        name: files for name, files in modules.items()
        if name not in STDLIB_39 and name not in LOCAL_PACKAGES
    }
    payload = {
        "package": here,
        "python_files": len(list(_iter_python(here))),
        "imported_top_level": sorted(modules),
        "third_party": {k: v for k, v in sorted(third_party.items())},
        "zero_runtime_dependencies": not third_party,
    }
    if fmt == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("skillscan self-check: dependencies")
        print("  %d python files under %s" % (payload["python_files"], here))
        print("  imports: %s" % ", ".join(payload["imported_top_level"]))
        if third_party:
            print("  NOT stdlib:")
            for name, files in sorted(third_party.items()):
                print("    - %s (used by %s)" % (name, ", ".join(files[:4])))
            print("  -> the zero-dependency claim in README/SECURITY is now false")
        else:
            print("  all imports are standard library or intra-package  -> claim holds")
    return 1 if third_party else 0


__all__ = ["audit_dependencies", "imported_modules"]


def package_root() -> str:
    """Absolute path of the ``skillscan`` package directory."""
    return os.path.dirname(os.path.abspath(__file__))


def third_party_imports(root: Optional[str] = None) -> Dict[str, List[str]]:
    """Top-level imports in the shipped package that are neither stdlib nor local.

    Empty means the zero-runtime-dependency claim holds.
    """
    modules = imported_modules(root or package_root())
    return {
        name: files for name, files in sorted(modules.items())
        if name not in STDLIB_39 and name not in LOCAL_PACKAGES
    }
