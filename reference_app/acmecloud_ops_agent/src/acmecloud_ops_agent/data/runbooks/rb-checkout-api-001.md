# Checkout API Latency and Downstream Timeout Runbook

## Symptoms
- p99 checkout latency exceeding 2000ms or partial basket submission failures.
- Upstream retries amplifying load on `payment-api` and `ledger-db`.

## Immediate Triage
1. Confirm whether latency originates in `checkout-api` workers or downstream `payment-api` calls.
2. Inspect retry budgets and verify exponential backoff limits are intact.

## Recovery Procedure
1. Cap client retry concurrency to prevent cascading pressure on `payment-api`.
2. Switch non-critical receipt notifications to asynchronous queue deferral.
3. Escalate to `payments-team` Service Owner if degradation persists past 10 minutes.
