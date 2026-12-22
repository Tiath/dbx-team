# DBX Team Edition

Multi-tenant IAM & unified execution audit gateway built upon open-source DBX (Apache-2.0).

Supported databases: StarRocks, MySQL, PostgreSQL, SQLite, Redis, MongoDB, DuckDB, ClickHouse, SQL Server, Oracle, Elasticsearch, MariaDB, TiDB, OceanBase, openGauss, GaussDB, KingbaseES, and more.

## Features

- Built-in multi-user & group IAM (`admin` / `auditor` / `member`) with server-side credential custody
- Database-scoped 5-action RBAC (`query` / `dml` / `ddl` / `export` / `admin`) and Fail-Closed SHA-256 hash-chained audit gateway
- SQL editor with syntax highlighting, autocomplete, and formatting
- AI SQL assistant (Claude, OpenAI, or any OpenAI-compatible endpoint)
- Virtual-scrolled data grid with inline editing, ER diagram, schema diff, explain plan
- Data import/export (CSV, Excel, JSON, Parquet), Redis key browser, and MongoDB document CRUD

## Links

- GitHub (DBX Team Edition): https://github.com/Tiath/dbx-team
- Upstream Project: https://github.com/t8y2/dbx
