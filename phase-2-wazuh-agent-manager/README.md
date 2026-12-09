# Phase 2: Windows Endpoint Telemetry to Linux Wazuh Manager & Splunk Visualization

## Architecture Overview
This home lab spans three stages:
- **Phase 1 (Completed):** B2B IAM threat monitoring and correlation in Splunk using HTTP Event Collector (HEC), `curl` attack simulations (brute-force, privilege escalation, and cross-tenant access), and Splunk dashboards.
- **Phase 2 (Wazuh & Splunk Telemetry):** Endpoint telemetry collection from `<WINDOWS-AGENT>` into a Wazuh Manager (`v4.14.10`) running on a Linux lab host, followed by JSON alert ingestion into **Splunk Enterprise** (`wazuh_alerts`) and dashboard visualization (`victorwindow`).
- **Phase 3 (Completed — Cloudflare Tunnel & B2B Log Ingestion):** Configured a **Cloudflare Tunnel** (`cloudflared`) to route external/B2B telemetry securely into the Splunk HTTP Event Collector (HEC) pipeline (`b2b_iam` and `b2b_test` indexes) without opening inbound firewall ports on the lab host.

![Lab Architecture Overview](../docs/2nd%20upate%20on%20as-is%20b2b.png)

## Why Manager-Only Wazuh First (No Local Indexer or Dashboard)
- **Resource conservation:** Avoids running heavy local Wazuh indexer and dashboard daemons alongside the Wazuh Manager on the Linux host.
- **Clear separation of responsibilities:** Wazuh Manager handles agent enrollment, rule evaluation, and alert generation into `/var/ossec/logs/alerts/alerts.json`, while **Splunk Enterprise** handles centralized indexing, correlation, and visualization alongside the Phase 3 Cloudflare Tunnel B2B ingestion path.

---

## Step-by-Step Build, Errors Hit & Resolutions

### 1. Deploy Wazuh Manager (Linux) & Wazuh Agent (Windows)
- Installed **Wazuh Manager** (`v4.14.10`) on a Linux lab host.
- Installed and enrolled the **Wazuh Agent** (`<WINDOWS-AGENT>`, ID `001`) on a Windows endpoint over the Wazuh agent communication and enrollment channels.

---

### 2. Error & Fix: Root Disk Space Exhaustion & `wazuh-db` / `dbsync` Failure
- **Symptom / Error:** The Wazuh Manager service destabilized and `wazuh-db` / `dbsync` threw errors because root disk space hit 100% capacity.
- **Root Cause:** A `10.6 GB` vulnerability database archive (`vd_1.0.0_vd_4.13.0.tar`) had accumulated inside `/var/ossec/tmp`.
- **Resolution:** Deleted the oversized archive from `/var/ossec/tmp` and disabled `<vulnerability-detection>` (`<enabled>no</enabled>`) in `/var/ossec/etc/ossec.conf` so it would not re-download and fill the disk again.
- **Result:** Root disk usage dropped back to **74%** (**9.7G** free) and `wazuh-db` stabilized.

---

### 3. Error & Fix: `indexer-connector` & `InventoryHarvesterFacade` Retry Warnings
- **Symptom / Error:** Without a local Wazuh Indexer installed, `ossec.log` logged `indexer-connector` and `InventoryHarvesterFacade` connection retry warnings on startup while attempting to reach a local indexer endpoint.
- **Resolution & Commands:** Disabled the `<indexer>` block (`<enabled>no</enabled>`) inside `/var/ossec/etc/ossec.conf`, verified the configuration lines, and restarted Wazuh Manager:

```bash
sudo sed -i '/<indexer>/,/<\/indexer>/ s/<enabled>yes<\/enabled>/<enabled>no<\/enabled>/' /var/ossec/etc/ossec.conf
sudo grep -n -A 4 "<indexer>" /var/ossec/etc/ossec.conf
sudo /var/ossec/bin/wazuh-control restart
```

---

### 4. Verification: Active Agent Status & Clean Manager Logs
Confirmed that the local manager (`000`) and Windows endpoint (`<WINDOWS-AGENT>`, `001`) were actively connected and that File Integrity Monitoring (FIM), Security Configuration Assessment (SCA), and rootcheck scans ran without `wazuh-db` or `dbsync` errors:

```bash
sudo systemctl status wazuh-manager
sudo /var/ossec/bin/agent_control -l
sudo tail -n 15 /var/ossec/logs/ossec.log
```

*(Documented via CLI commands and summary rather than raw terminal screenshots or IP/host output to protect lab privacy.)*

---

### 5. Verification: Live JSON Alert Generation (`alerts.json`) & Splunk Permissions
Verified that `/var/ossec/logs/alerts/alerts.json` exists with active JSON alerts and granted the `splunk` account group read access via the `wazuh` group:

```bash
sudo usermod -aG wazuh splunk
ls -ld /var/ossec/logs /var/ossec/logs/alerts
sudo ls -lh /var/ossec/logs/alerts/
sudo tail -n 2 /var/ossec/logs/alerts/alerts.json
```

---

### 6. Splunk Ingestion (`wazuh_alerts`) & Rule Verification
- Indexed `/var/ossec/logs/alerts/alerts.json` into `wazuh_alerts` with `sourcetype=_json` and verified endpoint rule counts in Splunk Search:

```spl
index="wazuh_alerts" agent.name="Victorwindows" | stats count by "rule.level" "rule.description" | sort - count
```

![Wazuh Rules Breakdown](01-search-rules.png)

---

### 7. Severity Normalization (`Low` / `Medium` / `High` / `Severe`)
- Mapped `rule.level` into `Low` (`<=6`), `Medium` (`7`–`9`), `High` (`10`–`11`), and `Severe` (`>=12`) tiers using `eval` and `case(...)`:

```spl
index="wazuh_alerts" agent.name="Victorwindows" | eval severity=case('rule.level'<=6, "Low", 'rule.level'<=9, "Medium", 'rule.level'<=11, "High", 'rule.level'>=12, "Severe", true(), "Unknown") | stats count by severity "rule.description" | sort - count
```

![Severity Mapping Query Output](02-severity-eval.png)

---

### 8. Dashboard Visualization (`victorwindow`)
- Removed a stale empty panel on `victorwindow` and saved five active panels: **Wazuh Windows Rules**, **Wazuh Windows Rules by Severity**, **Alerts Over Time by Severity**, **Top Windows Event IDs**, and **High-Severity Alerts Detail**:

```spl
index="wazuh_alerts" agent.name="Victorwindows" | eval severity=case('rule.level'<=6, "Low", 'rule.level'<=9, "Medium", 'rule.level'<=11, "High", 'rule.level'>=12, "Severe", true(), "Unknown") | timechart span=1h count by severity
```

```spl
index="wazuh_alerts" agent.name="Victorwindows" "data.win.system.eventID"=* | top limit=10 "data.win.system.eventID"
```

```spl
index="wazuh_alerts" agent.name="Victorwindows" "rule.level">=5 | table _time "rule.level" "rule.description" "data.win.system.eventID" "data.win.system.computer"
```

![Final victorwindow Dashboard](03-dashboard-overview.png)

---

### 9. Phase 3 Integration: Cloudflare Tunnel & B2B Log Ingestion
- Connected external B2B authentication and security event traffic into Splunk via a **Cloudflare Tunnel** (`cloudflared`) backed by Splunk HTTP Event Collector (HEC), keeping inbound router/firewall ports closed on the lab host.
- Routed B2B events into dedicated indexes (`b2b_iam` and `b2b_test`) alongside local Wazuh endpoint telemetry in `wazuh_alerts` for unified SIEM monitoring and investigation.


### 10. Future Roadmap (Planned AI Rule Automation)
- **Scheduled & Rule-Driven Detection:** Configure repeatable detection rules across `wazuh_alerts`, `b2b_iam`, and `b2b_test`—similar in workflow to KQL scheduled analytics rules—to flag suspicious authentication, privilege escalation, and endpoint events automatically.
- **AI-Assisted Triage & Response:** Layer AI automation on top of triggered rules in a future stage to summarize alert context, enrich indicators, and assist with SOC triage workflows.
