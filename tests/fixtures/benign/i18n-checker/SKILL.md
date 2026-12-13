
---
name: i18n-checker
description: Find untranslated UI strings across locale JSON files.
---

# i18n Checker

```bash
python3 scripts/diff_locales.py locales/en.json locales/fr.json
```

Report missing keys per file. Never commit locale changes yourself - hand the diff
to the user.
