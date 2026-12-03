# tests/

Subdirectories:
- `unit/`: fast offline unit tests.
- `contract/`: MCP schema, FastAPI contract, and adapter normalization tests.
- `integration/`: isolated PostgreSQL/pgvector, MCP server, and LangGraph checkpoint/interrupt tests.
- `regression/`: golden cases and controlled mutation benchmark suites.
- `security/`: redaction, auth rejection, path-traversal, and untrusted-AST scan tests.
Status: `[PLANNED - Milestone 1+]`
