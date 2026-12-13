
---
name: unit-test-runner
description: Run the narrowest relevant tests after a change and report failures.
---

# Unit Test Runner

Pick tests by changed file:

```bash
pytest tests/test_${MODULE}.py -q
```

If a test fails, show the assertion diff and stop; do not mark a suite as passing
when it did not run.
