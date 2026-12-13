#!/usr/bin/env python3
# skillscan:ignore-all -- like scripts/api_publish.py, this tool authenticates to
# api.github.com with a token read from the environment, so EXF-001 (a credential-shaped
# name plus a network sink in one file) is structural here. It never reads user files and
# never uploads file contents; the waiver is file-scoped and still listed in reports.
"""Repair commit messages on GitHub without changing any tree object.

Motivation: two commit messages here were created from shell strings containing backticks, so the
shell substituted the output of `pip install` into them - leaking local sandbox paths into the
public history. This tool rebuilds the affected commits through the git data API, changing only the
message, keeping tree/parents/author/committer/dates identical, then moves the branch, tag and
release.

The ancestor set is a DAG, not a chain: squashed PR merges and API-created commits mean an affected
commit can sit behind a secondary parent, so a first-parent walk can report "clean" while the commit
is still reachable from the branch. This walks all parents, rebuilds in topological order (parents
before children) and copies every commit whose ancestry changed, even if its own message is fine.

    python3 scripts/rewrite_messages.py <owner/repo> [branch] --tag v0.1.0 --dry-run
    python3 scripts/rewrite_messages.py yimiller/skillscan main --tag v0.1.0 --messages map.json

`--messages` is a JSON object mapping a commit sha prefix to the full replacement message; anything
not listed gets the noise stripped by clean(). After rewriting, the tool asserts the tree hash is
unchanged before moving any ref, and the branch protection flag `allow_force_pushes` must be on
(see docs/releasing.md), because the head sha changes.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

if __package__ in (None, ""):  # scripts are run as files, not imported
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _cli_util import force_utf8_streams  # noqa: E402

API = "https://api.github.com"
NOISE = re.compile(
    r"^(Looking in indexes:|Obtaining file:|  Installing build dependencies"
    r"|  Checking if build backend|  Getting requirements to build"
    r"|  Preparing editable metadata|  Building wheel for|  Created wheel for"
    r"|  Stored in directory:|Successfully built|Building wheels for collected"
    r"|/usr/bin/bash:)")
PATHS = re.compile(r"/workspace/[0-9a-zA-Z._/-]+|/tmp/pip-ephem-\S+|file:///workspace\S+")


def gh(token: str, method: str, path: str, body=None):
    url = path if path.startswith("http") else API + path
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", "application/vnd.github+json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        sys.exit("github API %s %s -> %s %s"
                 % (method, url, exc.code, exc.read().decode("utf-8", "replace")[:300]))


def is_affected(message: str) -> bool:
    return bool(PATHS.search(message)) or any(
        NOISE.match(line.strip()) for line in message.split("\n"))


def clean(message: str) -> str:
    """Strip substituted command output and rewrite absolute paths that leaked."""
    kept = []
    for line in message.split("\n"):
        if NOISE.match(line.strip()):
            continue
        kept.append(PATHS.sub("[local-path-removed]", line))
    text = "\n".join(kept).strip("\n")
    return text or message.split("\n")[0]


def topo_order(nodes: dict):
    """Parents before children, stable for equal depth.

    Depth here means 1 + max(depth of parents), which is a valid build order for a DAG and avoids
    recursion on long histories. Nodes whose parents are missing (not fetched) sort first.
    """
    depth = {}

    def depth_of(sha, stack=()):
        if sha in depth:
            return depth[sha]
        if sha in stack:  # defensive: a malformed graph must not hang
            return 0
        parents = [p["sha"] for p in (nodes[sha].get("parents") or []) if p["sha"] in nodes]
        depth[sha] = 1 + max((depth_of(p, stack + (sha,)) for p in parents), default=-1)
        return depth[sha]

    return sorted(nodes, key=lambda s: (depth_of(s), s))


def build_plan(nodes: dict, overrides: dict, order: list):
    """Return {sha: new_message_or_None}; None means 'copy unchanged, parents permitting'."""
    plan = {}
    for sha in order:
        message = nodes[sha]["message"]
        replacement = None
        for prefix, text in overrides.items():
            if sha.startswith(prefix):
                replacement = text.rstrip("\n")
                break
        plan[sha] = replacement if replacement is not None else (
            clean(message) if is_affected(message) else None)
    return plan


def main() -> int:
    force_utf8_streams()
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("branch", nargs="?", default="main")
    ap.add_argument("--tag", default="")
    ap.add_argument("--messages", default="",
                    help="JSON map of commit sha prefix -> full replacement message")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--limit", type=int, default=400, help="max commits in the ancestor DAG")
    args = ap.parse_args()

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        print("set GH_TOKEN (or GITHUB_TOKEN)", file=sys.stderr)
        return 2
    overrides = json.load(open(args.messages, encoding="utf-8")) if args.messages else {}

    head = gh(token, "GET", "/repos/%s/git/ref/heads/%s" % (args.repo, args.branch))["object"]["sha"]

    nodes = {}
    queue = [head]
    while queue:
        sha = queue.pop(0)
        if sha in nodes:
            continue
        nodes[sha] = gh(token, "GET", "/repos/%s/git/commits/%s" % (args.repo, sha))
        for parent in nodes[sha].get("parents") or []:
            if parent["sha"] not in nodes:
                queue.append(parent["sha"])
        if len(nodes) > args.limit:
            print("history larger than --limit %d; refusing" % args.limit, file=sys.stderr)
            return 1

    order = topo_order(nodes)
    plan = build_plan(nodes, overrides, order)
    affected = [s for s in order if plan[s] is not None]
    print("%d commits in the ancestor DAG of %s, %d message(s) to repair"
          % (len(nodes), head[:8], len(affected)))
    for sha in affected:
        print("   %s  %r -> %r" % (sha[:8], nodes[sha]["message"].split("\n")[0][:44],
                                  plan[sha].split("\n")[0][:44]))
    if not affected:
        print("nothing to do")
        return 0

    remap = {}
    new_commits = 0
    for sha in order:
        c = nodes[sha]
        message = plan[sha] if plan[sha] is not None else c["message"]
        parents = [remap.get(p["sha"], p["sha"]) for p in (c.get("parents") or [])]
        untouched = (plan[sha] is None
                     and parents == [p["sha"] for p in (c.get("parents") or [])])
        if untouched:
            remap[sha] = sha
            continue
        payload = {"message": message, "tree": c["tree"]["sha"], "parents": parents,
                   "author": c["author"], "committer": c["committer"]}
        if args.dry_run:
            print("dry-run: would create a commit for %s (%d -> %d chars)"
                  % (sha[:8], len(c["message"]), len(message)))
            remap[sha] = sha
            continue
        made = gh(token, "POST", "/repos/%s/git/commits" % args.repo, payload)
        remap[sha] = made["sha"]
        new_commits += 1
        if plan[sha] is not None:
            print("   rewrote %s -> %s" % (sha[:8], made["sha"][:8]))

    new_head = remap[head]
    if new_head == head:
        print("head unchanged")
        return 0
    if not args.dry_run:
        after = gh(token, "GET", "/repos/%s/git/commits/%s" % (args.repo, new_head))
        if after["tree"]["sha"] != nodes[head]["tree"]["sha"]:
            print("ABORT: tree changed (%s -> %s); this tool must not alter content"
                  % (nodes[head]["tree"]["sha"][:8], after["tree"]["sha"][:8]), file=sys.stderr)
            return 1
        print("tree unchanged: %s; created %d commit object(s)"
              % (after["tree"]["sha"][:8], new_commits))
        gh(token, "PATCH", "/repos/%s/git/refs/heads/%s" % (args.repo, args.branch),
           {"sha": new_head, "force": True})
        print("refs/heads/%s -> %s" % (args.branch, new_head[:8]))

        if args.tag:
            ref = gh(token, "GET",
                     "/repos/%s/git/ref/tags/%s" % (args.repo, urllib.parse.quote(args.tag, safe="")))
            obj = ref["object"]
            if obj["type"] == "tag":
                old = gh(token, "GET", "/repos/%s/git/tags/%s" % (args.repo, obj["sha"]))
                made = gh(token, "POST", "/repos/%s/git/tags" % args.repo,
                          {"tag": args.tag, "message": old["message"], "object": new_head,
                           "type": "commit", "tagger": old["tagger"]})
                target, kind = made["sha"], "annotated"
            else:
                target, kind = new_head, "lightweight"
            gh(token, "PATCH",
               "/repos/%s/git/refs/tags/%s" % (args.repo, urllib.parse.quote(args.tag, safe="")),
               {"sha": target, "force": True})
            print("tag %s (%s) -> %s" % (args.tag, kind, target[:8]))
            rel = gh(token, "GET", "/repos/%s/releases/tags/%s" % (args.repo, args.tag))
            if rel.get("id"):
                gh(token, "PATCH", "/repos/%s/releases/%s" % (args.repo, rel["id"]),
                   {"tag_name": args.tag, "target_commitish": new_head})
                print("release retargeted: %s" % rel.get("name"))
    print("\ndone: https://github.com/%s/commits" % args.repo)
    return 0


if __name__ == "__main__":
    sys.exit(main())
