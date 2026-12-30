# SQL Plan Lens

Interactive SQL SARGability auditor, composite B-tree index advisor, and execution plan simulator running on Cloudflare Workers.

## Features
- **Execution Plan Simulation**: Estimates Index Seek, Index Range Scan, Full Table Scan, Hash Join, Hash Aggregate, and External Filesort costs.
- **ESR Composite Index Advisor**: Generates ready-to-run `CREATE INDEX` DDL ordered by Equality, Sort, and Range rules.
- **SARGability Auditor**: Detects non-SARGable functions in `WHERE`, leading-wildcard `LIKE '%...'`, `SELECT *`, `OR` predicates, negations, and deep `OFFSET` pagination.

## API
- `GET /health` -> `{"ok":true}`
- `POST /api/analyze` -> `{ "sql": "...", "indexes": "...", "rows": 500000 }`