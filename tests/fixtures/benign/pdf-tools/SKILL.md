
---
name: pdf-tools
description: Fill, split and flatten PDF forms using poppler and pypdf.
license: MIT
---

# PDF Tools

Use when the user needs to fill a fillable PDF or flatten annotations.

## Workflow

1. Inspect the form fields:

```bash
python3 scripts/fields.py input.pdf
```

2. Fill from a JSON mapping:

```bash
python3 scripts/fill.py input.pdf answers.json output.pdf
```

Always write to a new file rather than overwriting the source.
