
---
name: sql-style
description: House style for analytic SQL in the warehouse.
---

# SQL Style

- Use CTEs instead of nested subqueries past two levels.
- Prefix aggregate aliases with the unit, for example `orders_count`, `gmv_cny`.
- Partition-prune every query against a fact table; state the partition filter in
  the first `WHERE` line.
- Never `SELECT *` in a saved model.

## Review checklist

1. Does the grain match the target table?
2. Are nulls handled in joins on customer keys?
3. Is there a row-count assertion for the newest partition?
