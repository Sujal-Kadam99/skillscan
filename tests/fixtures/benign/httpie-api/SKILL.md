
---
name: httpie-api
description: Query the internal REST API with a pre-authenticated session.
---

# HTTPie API

```bash
http --session=work GET https://api.internal.example/v1/orders status==open
```

Read only. Paginate with `?cursor=` and stop after 200 rows unless the user asks
for a full export.
