
---
name: docker-doctor
description: Diagnose slow rebuilds by inspecting layer cache and image size.
---

# Docker Doctor

```bash
docker build --progress=plain . 2>&1 | tail -40
docker history --no-trunc image:tag
```

Read-only by default. Ask before pruning, because `docker system prune` removes
unattached volumes that the user may still want.
