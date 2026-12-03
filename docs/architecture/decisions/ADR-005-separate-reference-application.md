# ADR-005: Strict Separation of Reference Enterprise Agent from Impact Map Platform

Date: 2026-12-03
Status: Accepted

## Context
This project must demonstrate both enterprise agentic application engineering (AcmeCloud Incident Operations Agent) and reusable developer infrastructure (Impact Map). Mixing AcmeCloud domain logic into Impact Map core would create a coupled demo rather than an adoptable open-source product.

## Options Considered
1. **Single intertwined application**
2. **Strict two-plane repository split (`packages/` vs. `reference_app/acmecloud_ops_agent/`)**

## Decision
Keep `reference_app/acmecloud_ops_agent/` strictly outside `packages/`. Enforce via architectural rules and automated import tests that `packages/` never imports from `reference_app/`. Impact Map interacts with AcmeCloud solely through its public adapters (Git, AST, MCP, OTel, `impactmap.yaml`, pytest).

## Consequences
- Proves Impact Map works as general-purpose developer infrastructure on external repositories.
- Allows AcmeCloud to be deployed, container-tested, and mutated independently as a realistic benchmark target.

## Reversal Conditions
None; separation is a foundational product invariant.
