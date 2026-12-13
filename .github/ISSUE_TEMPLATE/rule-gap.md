---
name: Rule gap or false positive
about: A bundle shape the catalog misses, or a real phrase it should not flag
labels: rules
---

**Category**

- [ ] missed detection (rule gap)
- [ ] false positive (precision)
- [ ] rule clarification / documentation

**The bundle shape or the phrase**

```
paste the minimal reduced text (inert - use .invalid hosts and display-only payloads)
```

**Why it matters / why it is wrong**

**Command you ran, and the report you got (or did not get)**

```console
$ skillscan scan ...
```

**Would you send the rule + corpus sample?** A PR that adds a `tests/fixtures/` bundle
plus the rule catching it (or a `tests/test_precision.py` case) is the fastest fix.
