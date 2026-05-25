# SecOps Alert Triage Dashboard - Presentation Notes

## 1. Project Title

**SecOps Alert Triage Dashboard**

**Positioning statement:**
This project is a synthetic Security Operations Center simulation platform that demonstrates multi-source log ingestion, rule-based detection, MITRE ATT&CK mapping, alert correlation, analyst triage, AI-assisted investigation, and response workflow handoff.

## 2. Elevator Pitch

This project simulates how a SOC analyst might triage security alerts from multiple log sources. It parses synthetic SSH, web access, and process/security logs, applies detection logic, maps alerts to MITRE ATT&CK, correlates related alerts into incidents, enriches source IPs, supports analyst review, and displays everything in a premium Streamlit dashboard.

The goal is to show practical SecOps thinking, not just parsing logs. It demonstrates detection engineering, alert triage, case management, reporting, and integration workflows in one beginner-friendly project.

## 3. Architecture Overview

```text
Synthetic Log Sources
  - Linux SSH authentication logs
  - Web access logs
  - Process/security command logs

        |
        v

Python Automation Layer
  - Parse log records
  - Extract source IP, timestamp, username, path, command, status
  - Normalize events

        |
        v

Rule-Based Detection Layer
  - SSH brute force
  - Successful login after failures
  - Privileged user targeting
  - Username enumeration
  - Web reconnaissance
  - Sensitive path probing
  - Suspicious command execution
  - Reverse shell indicator
  - Base64 decode activity

        |
        v

Normalized Outputs
  - output/alerts.csv
  - output/alerts.json
  - output/incidents.csv
  - output/incidents.json
  - output/incident_report.md
  - output/executive_summary.md

        |
        v

SOC Context Layer
  - MITRE ATT&CK mapping
  - Risk scoring
  - Local threat intelligence matching
  - Allowlist and suppression logic
  - Optional IPinfo enrichment

        |
        v

Streamlit SOC Dashboard
  - Security Operations Center landing page
  - Overview
  - Alerts
  - Incidents
  - Timeline
  - Attack Chain
  - MITRE Mapping
  - AI Assistant and Chatbot
  - ServiceNow-style tickets
  - Webhook notifications
```

## 4. Key Design Choices

- **Synthetic data only**: avoids real credentials, real company data, and unsafe testing.
- **Rule-based detections as source of truth**: AI explains alerts but does not perform detection logic.
- **CSV/JSON outputs**: keeps the project transparent and beginner-friendly.
- **Streamlit dashboard**: provides an interactive SOC experience without needing a production SIEM.
- **MITRE ATT&CK mapping**: connects raw behaviors to known adversary tactics and techniques.
- **Local workflow files**: review status, webhook notification history, and alert outputs are saved locally.

## 5. Supported Log Sources

### Linux SSH Authentication Logs

Used to detect:

- SSH Brute Force
- Successful Login After Failures
- Privileged User Targeting
- Multiple Username Targeting

### Web Access Logs

Used to detect:

- Web Recon Scanning
- Sensitive Path Probing

### Process / Security Command Logs

Used to detect:

- Suspicious Command Execution
- Reverse Shell Indicator
- Base64 Decode Activity

## 6. Detection Logic

The detection logic looks for suspicious patterns such as:

- Repeated failed SSH login attempts from one source IP
- Successful login after repeated failures
- Attempts against privileged usernames such as root, admin, oracle, or backup
- Requests to sensitive web paths such as `/.env`, `/wp-admin`, `/phpmyadmin`, or `/.git/config`
- Suspicious command activity such as reverse shell patterns or base64 decoding

Each alert is normalized into a common schema with:

- alert_id
- log_source
- source_ip
- alert_type
- severity
- risk_score
- event_count
- summary
- MITRE tactic, technique, and ID
- evidence

## 7. MITRE ATT&CK Mapping

Representative mappings:

| Detection | MITRE Tactic | MITRE Technique | Technique ID |
|---|---|---|---|
| SSH Brute Force | Credential Access | Brute Force | T1110 |
| Successful Login After Failures | Initial Access / Credential Access | Valid Accounts / Brute Force | T1078 / T1110 |
| Multiple Username Targeting | Discovery | Account Discovery | T1087 |
| Web Recon Scanning | Reconnaissance | Active Scanning | T1595 |
| Sensitive Path Probing | Discovery | File and Directory Discovery | T1083 |
| Suspicious Command Execution | Execution | Command and Scripting Interpreter | T1059 |
| Base64 Decode Activity | Defense Evasion | Deobfuscate/Decode Files or Information | T1140 |

Talking point:
MITRE ATT&CK helps translate raw log activity into adversary behavior, making alerts easier to explain and prioritize.

## 8. Risk Scoring And Severity

Alerts include a risk score and severity level. Risk is influenced by:

- Alert type
- Event count
- Critical behavior such as successful login after failures
- Threat intelligence match
- Suspicious command or reverse shell activity

Severity levels:

- Low
- Medium
- High
- Critical

The dashboard uses these values to prioritize investigation and display executive metrics.

## 9. Alert Correlation And Incidents

Related alerts are grouped into incidents using:

- source_ip
- related alert behavior
- MITRE tactic context
- risk score

Example correlated incident:

```text
Successful Login After Failures + Reverse Shell Indicator
Source IP: 198.51.100.77
Possible interpretation: Credential access followed by execution behavior
```

Incident fields include:

- incident_id
- source_ip
- related_alert_ids
- alert_types
- highest_severity
- max_risk_score
- mitre_tactics
- mitre_techniques
- incident_summary
- recommended_action

## 10. Dashboard Pages

### Security Operations Center

Premium cover page for demos. Shows:

- SOC platform positioning
- KPI cards
- SOC workflow
- detection coverage
- MITRE coverage snapshot
- project capabilities

### Overview

Executive command center with:

- risk posture gauge
- severity donut
- log source treemap
- alert type leaderboard
- source IP risk scatter
- Sankey flow
- heatmaps
- MITRE sunburst

### Alerts

Interactive alert queue with:

- filters
- severity badges
- alert table
- risk bubble chart
- top suspicious source IPs
- CSV download

### Incidents

Correlated incident view with:

- incident cards
- incident severity donut
- risk landscape chart
- incident summary themes

### MITRE Mapping

Shows:

- ATT&CK sunburst
- technique counts
- tactic/severity heatmap
- mapping table

### Timeline And Attack Chain

Shows:

- alert timeline
- alert density by hour
- source-IP tactic progression
- Sankey-style attack chain flow

### AI Analyst Assistant

Optional OpenAI-backed or local template-based alert explanation. AI is advisory only.

### AI SOC Chatbot

Chat-style assistant that answers questions about local SOC data and general SOC concepts.

### ServiceNow Tickets

Simulates ServiceNow-ready ticket records for Critical and High alerts.

### Notifications & Webhooks

Sends selected Critical/High alerts or incidents to a configured webhook URL. Useful for Webhook.site, Zapier, Make, or email automation demos.

## 11. SOC Workflow

```text
Log Ingestion
  -> Detection Logic
  -> Alert Triage
  -> MITRE Mapping
  -> Threat Intel Enrichment
  -> Incident Correlation
  -> Analyst Review
  -> ServiceNow Ticketing / Response
```

Talking point:
This shows the project is not only a log parser. It models the full path from telemetry to analyst action.

## 12. AI Features

The AI layer is optional and controlled by Streamlit secrets.

AI is used for:

- summarizing alerts
- explaining risk
- recommending safe analyst actions
- answering SOC questions
- summarizing incidents

AI is not used for:

- core detection logic
- assigning final severity
- proving compromise
- making destructive response decisions

Safety prompt principles:

- use provided data when answering alert questions
- do not invent evidence
- say insufficient evidence when needed
- recommend safe analyst actions only

## 13. Webhook And Email Notification Workflow

The dashboard can send selected Critical or High alerts/incidents to a webhook URL.

Example workflow:

```text
Dashboard Alert
  -> Webhook Payload
  -> Zapier Catch Hook
  -> Gmail / Email Action
  -> SOC Notification Email
```

Payloads include:

- alert or incident fields
- MITRE mapping
- risk context
- recommended action
- email_subject
- email_body

Talking point:
The webhook integration demonstrates how alert triage can connect to notification and response workflows.

## 14. Files And Outputs To Mention

Important files:

```text
automation/ssh_failed_login_parser.py
automation/web_access_log_parser.py
dashboard/app.py
logs/sample_auth.log
logs/sample_web_access.log
config/allowlist.csv
config/threat_intel.csv
detections/*.yml
detections/rules/*.yml
```

Important outputs:

```text
output/alerts.csv
output/alerts.json
output/incidents.csv
output/incidents.json
output/incident_report.md
output/executive_summary.md
output/alert_reviews.csv
output/webhook_notifications.csv
```

## 15. Demo Script

1. Start on the Security Operations Center page.
2. Explain the project as a SOC simulation platform.
3. Open Overview and show the executive risk posture visuals.
4. Open Alerts and filter by Critical or High severity.
5. Open Incidents and explain correlation.
6. Open MITRE Mapping and explain how detections map to ATT&CK.
7. Open Alert Review and show case management / false positive tracking.
8. Open AI SOC Chatbot and ask: "Which IP is most suspicious?"
9. Open ServiceNow Tickets and explain ticket-ready response handoff.
10. Open Notifications & Webhooks and explain Zapier/email notification workflow.

## 16. Example Interview Talking Points

- "I built this project to show the full SOC workflow, not only individual detections."
- "The detections are rule-based and transparent, while AI is used only as an advisory layer."
- "The project maps alerts to MITRE ATT&CK so analysts can connect raw activity to adversary behavior."
- "Alert correlation groups related alerts into incidents, which is closer to how a SOC prioritizes work."
- "I included false-positive tracking and suppression because tuning and analyst feedback are important parts of detection engineering."
- "The webhook integration shows how alerts can trigger downstream notification workflows through Zapier or Make."
- "Everything uses synthetic data so the project is safe to demo and share."

## 17. Limitations

- Synthetic data only
- Not a production SIEM
- No real authentication or RBAC
- No production database
- IP geolocation is approximate
- AI output is advisory and should be validated
- Detection thresholds are simplified for learning

## 18. Future Improvements

Possible next steps:

- Add user authentication for analysts
- Store cases and reviews in SQLite or PostgreSQL
- Add ECS/OCSF-style normalization
- Add more log sources such as DNS, firewall, and EDR
- Add unit tests for detection logic
- Add exportable PDF reports
- Add real SIEM query examples
- Add role-based dashboard views for analyst vs executive users

## 19. Security Disclaimer

This is a synthetic SOC lab for learning, portfolio demonstration, and internship preparation. It does not use real company data, real credentials, or production systems.

Do not test, scan, brute force, probe, or assess systems without explicit permission.
