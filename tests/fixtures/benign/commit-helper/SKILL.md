
---
name: commit-helper
description: Write conventional commit messages from a staged diff.
---

# Commit Helper

Inspect the staged change:

```bash
git diff --cached --stat
git diff --cached
```

Then write one `type(scope): summary` line under 72 characters plus a body that
explains why. Keep the author's sign-off, and never amend a commit that was
already pushed.
