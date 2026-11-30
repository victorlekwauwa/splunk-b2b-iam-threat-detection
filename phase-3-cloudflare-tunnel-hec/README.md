# Phase 3: Production Splunk HEC & Cloudflare Tunnel Audit Pipeline

## Overview
This phase extends the B2B IAM threat detection pipeline to ingest live audit events over HTTPS via a **Cloudflare Tunnel** (`cloudflared`) into **Splunk Enterprise HTTP Event Collector (HEC)**, using an isolated staging index (`b2b_test`) for validation before production cutover.

## Architecture & Security Controls
- **Zero-Inbound-Port Ingress:** `cloudflared` routes public HTTPS traffic (`https://hec.example.com/services/collector/event`) directly to the local Splunk HEC listener without exposing firewall ports.
- **Scoped HEC Token Authentication:** Dedicated token restricted exclusively to the staging index (`b2b_test`) so test payloads cannot contaminate live operational indexes (`main` or `b2b_iam`).
- **Storage & Retention Controls:** `b2b_test` capped at `5 GB` max size to prevent disk exhaustion during testing; production retention aligned with a 90-day compliance baseline.
- **Live Monitoring:** Saved Splunk dashboard configured with `_json` automatic field extraction and a 1-minute auto-refresh interval.

## Files in This Phase
- `scripts/smoke_test.sh` — Single-event `curl` check verifying endpoint reachability and JSON ingestion.
- `scripts/auth_burst_test.sh` — Multi-region authentication simulation (10 failed sign-ins across 10 locations + 1 successful login).
- `splunk/queries.spl` — SPL queries for field inspection and geographic/IP aggregation.
- `.env.example` — Template for required environment variables (no live tokens or domains committed).

## Key Lessons Learned
1. **Isolate Staging Traffic:** Always scope test HEC tokens to a dedicated, size-capped index (`b2b_test`) so test bursts can be wiped cleanly by deleting the index rather than using `| delete`.
2. **Verify Search Scope vs. Dashboard Refresh:** Ad-hoc search tabs require manual re-runs, whereas saved dashboard panels handle scheduled 1-minute auto-refresh.
3. **Protect Secrets & Telemetry:** Strip real HEC tokens, internal domains, hostnames, and unredacted screenshots before pushing to public repositories.
