# AI SOC Level 1 Triage Playbook (Read-Only)

Author: Victor Lekwauwa — Associate Security Analyst, Sarva Tech; CompTIA Security+ CE
Repo: splunk-b2b-iam-threat-detection

## Rules
Read-only only. No blocking, disabling, rule changes or incident closure without human approval.
Sample/sanitised logs only. No client data, secrets or personal information.
Verdict each alert: True Positive / False Positive / Needs Escalation, with evidence.

## 1. Brute-force logins
Check: failed count, time window, source IP, targeted accounts, any success after failures, MFA result.
Escalate if: success after failures, many accounts targeted, admin account, impossible travel.
Sample: 42 failures for admin in 10 min from one IP, then success, no MFA -> TRUE POSITIVE, escalate immediately.

## 2. Privilege escalation
Check: who granted role, old/new role, ticket/change record, time, actor privilege.
Escalate if: self-grant, no ticket, super-admin granted, outside hours.
Sample: standard user grants self tenant-admin at 02:14, no ticket -> TRUE POSITIVE, escalate.

## 3. Cross-tenant violations
Check: actor tenant vs target tenant, API path, data returned, role.
Escalate if: data from another tenant returned, repeated probing.
Sample: Tenant A user lists Tenant B invoices, 200 response -> TRUE POSITIVE, escalate. 403 blocked -> monitor, likely probing.

## Wazuh endpoint check
Correlate Splunk IAM alert with Wazuh agent: process, file integrity, auth logs on same host/user/time.
Sample: brute-force success + Wazuh new service installed 5 min later -> escalate as possible persistence.

## Handover note template
Alert / Time / User / Source / Evidence / Verdict / Risk / Next step for L2

## Limits
Sample logs only in this write-up. Free Splunk, no paid AI features assumed. Human approves all actions.
