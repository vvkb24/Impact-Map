# Ledger DB Connection Pool Exhaustion Runbook

## Symptoms
- Database connection acquisition timeouts across `payment-api` and `checkout-api`.
- Long-running uncommitted write transactions holding row locks.

## Immediate Triage
1. Query active connection counts by application client and identify blocked lock trees.
2. Check replica replication lag before routing read queries.

## Recovery Procedure
1. Terminate orphaned idle-in-transaction sessions exceeding SLA thresholds with `platform-team` authorization.
2. Temporarily throttle batch reconciliation jobs until connection headroom returns below 70%.
3. Obtain explicit Incident Commander approval before failing over the primary writer node.
