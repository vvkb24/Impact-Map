---
trigger: glob
globs: "*.py, pyproject.toml"
description: Python engineering standards for typing, Pydantic models, error handling, logging, and Windows CP1252 ASCII compatibility.
---

# Python Engineering Standards

1. **Typing & Validation**:
   - Add full type annotations on all functions, methods, and return types; validate with `mypy`.
   - Use Pydantic v2 `BaseModel` (strict/explicit fields) for domain schemas, API contracts, and configuration.
2. **ASCII-Only Source & Output**:
   - Keep all `.py` files, comments, docstrings, print statements, and log messages strictly ASCII-only (no emojis or Unicode symbols) for Windows CP1252 compatibility.
   - Use `[PASS]`, `[FAIL]`, `->`, and `-` in terminal output.
3. **Error Handling & Logging**:
   - Never use bare `except:` or silent `except Exception: pass`.
   - Raise typed domain exceptions with context and propagate correlation IDs via structured logging (`structlog` or standard structured JSON logging).
4. **Clean Dependency Injection**:
   - Inject DB sessions, HTTP/MCP clients, LLM stubs/providers, and clocks via explicit protocols/constructors rather than global singletons.
5. **Tooling & Style**:
   - Format and lint with `ruff`; keep functions single-purpose with shallow nesting; avoid circular imports.
