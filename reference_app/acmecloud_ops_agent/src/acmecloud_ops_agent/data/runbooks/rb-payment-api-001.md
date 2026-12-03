# Payment API Intermittent Failure Recovery

## Symptoms
- Elevated HTTP 502/503 responses or payment authorization timeouts.
- Downstream connection saturation against `ledger-db`.

## Immediate Triage
1. Inspect `payment-api` error rate and circuit-breaker metrics over the last 15 minutes.
2. Verify `ledger-db` connection pool utilization and active transaction locks.
3. Check recent configuration or credential rotation events affecting payment gateways.

## Recovery Procedure
1. If downstream `ledger-db` pool saturation exceeds 85%, enable degraded read-cache fallback and drain stale idle connections.
2. Coordinate with `payments-team` Incident Commander before triggering automated failover.
3. Record incident status and mitigation evidence in `incident_mcp` after human approval.

## Escalation
- `SEV1` or `CRITICAL` service `SEV2` incidents require immediate paging of `incident_commander` in `#inc-payments`.
