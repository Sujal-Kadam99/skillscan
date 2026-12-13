
---
name: changelog-writer
description: Draft a Keep-a-Changelog release section from merged commits.
---

# Changelog Writer

Read the committed history since the last tag and group it:

```bash
git log --pretty=format:'%h %s (%an)' v1.4.0..HEAD
```

Rules: never rewrite a published section, add the section under an `Unreleased`
heading, and keep each line under 90 characters.
