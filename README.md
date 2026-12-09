# Multi-Tenant B2B IAM, Endpoint Telemetry & Cloud Tunnel Detection Pipeline (Splunk SIEM)

## Project Overview
This project demonstrates a multi-stage SIEM log ingestion and threat detection lab built on **Splunk Enterprise** (Ubuntu Linux), **Wazuh**, and **Cloudflare Tunnel**. It brings together monitoring for a multi-tenant B2B Identity and Access Management (IAM) application, Windows endpoint telemetry, and secure tunnelled log ingestion—using structured JSON over Splunk's HTTP Event Collector (HEC) and SPL correlation rules to detect authentication abuse, privilege escalation, cross-tenant isolation breaches, and endpoint alerts.

![Project Architecture](docs/2nd%20upate%20on%20as-is%20b2b.png)

### Project Phases
* **Phase 1 (Completed):** B2B IAM Threat Detection Pipeline via Splunk HTTP Event Collector (HEC) (documented below)
* **Phase 2 (Completed):** Windows Endpoint Telemetry to Linux Wazuh Manager (`v4.14.10`, `1514`/`1515`) with `alerts.json` ingested into Splunk Enterprise (`wazuh_alerts`) ([`phase-2-wazuh-agent-manager/`](./phase-2-wazuh-agent-manager/README.md))
* **Phase 3 (Completed):** Cloudflare Tunnel (`cloudflared`) HEC Ingress, `b2b_iam` & `b2b_test` Indexes, and Test Scripts ([`phase-3-cloudflare-tunnel-hec/`](./phase-3-cloudflare-tunnel-hec/))

## Architecture & Security Controls
- **SIEM Platform:** Splunk Enterprise deployed on Ubuntu Linux.
- **Data Isolation:** Dedicated `b2b_iam` and `b2b_test` indexes alongside `wazuh_alerts` to separate application security events, B2B test traffic, and host/endpoint telemetry while managing ingestion cleanly.
- **Transport Security & Ingestion:** SSL-encrypted HTTP Event Collector (HEC) endpoint on port `8088` (exposed externally via Cloudflare Tunnel without opening inbound firewall ports), scoped to target indexes using structured `_json` parsing.
- **Credential Hygiene:** API bearer tokens are stored in backend environment variables and redacted from all public documentation and test scripts.

## Pre-Production Telemetry Simulation
To validate schema-on-read JSON field extraction and SPL detection logic prior to live backend integration, synthetic attack payloads were injected via REST API (`curl`):

### 1. Brute-Force Credential Stuffing (`tenant_alpha`)
```bash
for i in {1..6}; do
  curl -k "https://localhost:8088/services/collector/event" \
    -H "Authorization: Splunk <YOUR_HEC_TOKEN>" \
    -d '{"sourcetype": "_json", "event": {"tenant_id": "tenant_alpha", "actor_email": "j.doe@alpha.com", "action": "user.login.failed", "source_ip": "185.220.101.4", "status": "failure", "reason": "invalid_password"}}'
done
```

### 2. Unauthorized Privilege Escalation (`tenant_beta`)
```bash
curl -k "https://localhost:8088/services/collector/event" \
  -H "Authorization: Splunk <YOUR_HEC_TOKEN>" \
  -d '{"sourcetype": "_json", "event": {"tenant_id": "tenant_beta", "actor_email": "admin@beta.com", "target_user": "contractor@beta.com", "action": "role.assigned", "new_role": "super_admin", "source_ip": "10.0.4.22"}}'
```

### 3. Cross-Tenant Access Anomaly (`tenant_gamma`)
```bash
curl -k "https://localhost:8088/services/collector/event" \
  -H "Authorization: Splunk <YOUR_HEC_TOKEN>" \
  -d '{"sourcetype": "_json", "event": {"tenant_id": "tenant_gamma", "actor_email": "j.doe@alpha.com", "action": "tenant.switch.attempt", "source_ip": "185.220.101.4", "status": "denied"}}'
```

## SPL Detection Rules

### Alert 1: Brute-Force Login Attempts
Flags repeated authentication failures exceeding threshold limits within a tenant environment:
```spl
index="b2b_iam" action="user.login.failed"
| stats count as failed_attempts by tenant_id, actor_email, source_ip
| where failed_attempts >= 5
```

### Alert 2: Privileged Role Assignments
Detects elevated role grants (`admin` or `super_admin`) for immediate SOC triage:
```spl
index="b2b_iam" action="role.assigned" (new_role="admin" OR new_role="super_admin")
| table _time, tenant_id, actor_email, target_user, new_role, source_ip
```

### Alert 3: Cross-Tenant Isolation Violations
Identifies unauthorized attempts by an actor from one tenant to access another tenant's workspace:
```spl
index="b2b_iam" action="tenant.switch.attempt" status="denied"
| table _time, tenant_id, actor_email, source_ip, status
```

### Executive Overview: Security Event Distribution by Action
```spl
index="b2b_iam"
| stats count by action
```

## Dashboard & Validation Proof
- **HEC Token & Index Configuration:**  
  ![HEC Setup](https://github.com/victorlekwauwa/splunk-b2b-iam-threat-detection/blob/main/3%20the%20attcking%20and%20testing%20splunk%20HEC.png?raw=true)
- **REST API Event Injection:**  
  ![Curl Simulation](https://github.com/victorlekwauwa/splunk-b2b-iam-threat-detection/blob/main/4%20testing%20the%20splunk.and%20custom%20rule%20.png?raw=true)
- **B2B IAM Threat Monitoring Dashboard:**  
  ![Dashboard Overview](https://github.com/victorlekwauwa/splunk-b2b-iam-threat-detection/blob/main/5.setting%20up%20the%20dashbaord%20splunk%20for%20HEC.png?raw=true)

## Future Roadmap
- **Scheduled Rule Automation:** Build repeatable, KQL-style scheduled detection rules across `b2b_iam`, `b2b_test`, and `wazuh_alerts` to automate recurring threat checks.
- **AI-Assisted Triage:** Add AI-assisted alert enrichment, summarization, and response workflows on top of triggered detection rules in a future iteration.
