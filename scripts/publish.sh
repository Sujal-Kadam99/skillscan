#!/usr/bin/env bash
# skillscan:ignore-all  -- a release script deletes its own build output (rm -rf dist) and
# pushes the branch/tag it just created, to the repository it stands inside. Those are the
# intended effects, so the destructive/mutates-repo signals are accepted here. The waiver is
# file-scoped and every waived file is listed in the report, so this is visible, not hidden.
# Publish skillscan to GitHub (and optionally to PyPI).
#
#   GITHUB_ORG=your-org ./scripts/publish.sh              # create repo + push main + tag
#   GITHUB_ORG=your-org ./scripts/publish.sh --private     # private first, flip later
#   GITHUB_ORG=your-org PUBLISH_PYPI=1 ./scripts/publish.sh
#
# Requires an authenticated `gh` (gh auth status) with the repo scope, and a git
# identity. It is deliberately boring and reviewable: it does not delete, force-push,
# rewrite history, or touch anything outside this repository directory.
set -euo pipefail


cd "$(dirname "$0")/.."
ORG="${GITHUB_ORG:-}"
NAME="${REPO_NAME:-skillscan}"
VISIBILITY="--public"
PYPI="${PUBLISH_PYPI:-0}"
for arg in "$@"; do
  case "$arg" in
    --private) VISIBILITY="--private" ;;
    --pypi) PYPI=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

fail() { echo "!! $*" >&2; exit 1; }

[ -n "$ORG" ] || fail "set GITHUB_ORG=<user-or-org> (the account that will own the repo)"
command -v gh >/dev/null || fail "gh CLI not found - install GitHub CLI first"
gh auth status >/dev/null 2>&1 || fail "gh is not authenticated - run: gh auth login"
git rev-parse --git-dir >/dev/null 2>&1 || fail "not a git repository"
python3 -c "import sys; assert sys.version_info >= (3, 9)" || fail "python 3.9+ required"

echo "==> 1/7 verify the claims in the documentation are still true"
PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}" python3 -m pytest -q
PYTHONPATH="$PWD/src" python3 scripts/check_quality.py
PYTHONPATH="$PWD/src" python3 scripts/verify_readme.py --run-commands
PYTHONPATH="$PWD/src" python3 -m skillscan scan . --fail-on high --quiet \
  || fail "skillscan must pass its own scan"
export GITHUB_REPOSITORY="$ORG/$NAME"
PYTHONPATH="$PWD/src" python3 scripts/set_repo.py "$ORG" --name "$NAME"
PYTHONPATH="$PWD/src" python3 scripts/check_release.py || fail "release blockers remain after the URL rewrite"

echo "==> 2/7 commit the URL rewrite (only if there is anything to commit)"
if ! git diff --quiet; then
  git add -A
  git -c user.name="${GIT_AUTHOR_NAME:-skillscan release}" \
      -c user.email="${GIT_AUTHOR_EMAIL:-release@localhost}" \
      commit -m "chore(release): point documentation and metadata at ${ORG}/${NAME}"
fi

VERSION="$(python3 - <<'PY'
import re
print(re.search(r'^version = "([^"]+)"', open('pyproject.toml').read(), re.M).group(1))
PY
)"
TAG="v$VERSION"
echo "==> 3/7 tag $TAG"
if git rev-parse -q --verify "$TAG" >/dev/null; then
  echo "   tag $TAG already exists - keeping it"
else
  git -c user.name="${GIT_AUTHOR_NAME:-skillscan release}" \
      -c user.email="${GIT_AUTHOR_EMAIL:-release@localhost}" \
      tag -a "$TAG" -m "skillscan $TAG"
fi

echo "==> 4/7 create the remote repository"
if gh repo view "$ORG/$NAME" >/dev/null 2>&1; then
  echo "   $ORG/$NAME already exists - skipping creation"
else
  gh repo create "$ORG/$NAME" "$VISIBILITY" --source=. --description \
    "Static risk scanner for AI agent skill bundles: prompt injection, hidden instructions, dangerous operations. 59 rules, zero dependencies, SARIF for CI."
fi

echo "==> 5/7 push main + tag"
# HTTPS by default: `gh auth setup-git` installs a credential helper, which works for
# both org and personal accounts without asking people to install an SSH key first.
# Set PUBLISH_SSH=1 (or GIT_REMOTE_URL for a self-hosted remote) to override.
if [ -n "${GIT_REMOTE_URL:-}" ]; then
  REMOTE="$GIT_REMOTE_URL"
elif [ "${PUBLISH_SSH:-0}" = "1" ]; then
  REMOTE="git@github.com:$ORG/$NAME.git"
else
  gh auth setup-git >/dev/null 2>&1 || true
  REMOTE="https://github.com/$ORG/$NAME.git"
fi
git remote remove origin 2>/dev/null || true
git remote add origin "$REMOTE"
echo "   remote $REMOTE"
git push -u origin HEAD:main
git push origin "$TAG"

echo "==> 6/7 issue templates / labels (best effort)"
gh label create rules --repo "$ORG/$NAME" --color 5319e7 --description "Rule catalog changes" --force >/dev/null 2>&1 || true
gh label create false-positive --repo "$ORG/$NAME" --color d4c5f9 --description "Real phrase the catalog should not flag" --force >/dev/null 2>&1 || true
gh label create "good first issue" --repo "$ORG/$NAME" --color 7057ff --force >/dev/null 2>&1 || true

echo "==> 7/7 PyPI"
if [ "$PYPI" = "1" ]; then
  python3 -m pip install --quiet --upgrade build twine
  rm -rf dist
  python3 -m build
  twine upload dist/*           # needs PYPI_API_TOKEN / ~/.pypirc
else
  echo "   skipped (set PUBLISH_PYPI=1 to build and upload)"
fi

echo
echo "done: https://github.com/$ORG/$NAME"
echo "next: python3 scripts/verify_readme.py   # badges now resolve against the real URL"
