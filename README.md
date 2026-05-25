# SecOps Alert Triage Dashboard

Beginner-friendly security operations project for parsing synthetic security logs, generating alerts, mapping activity to MITRE ATT&CK, enriching IP addresses with IPinfo, and reviewing results in a Streamlit dashboard.

## Project Overview

This project simulates a small SOC alert triage workflow. It uses multiple synthetic log sources, applies simple detection logic, outputs normalized alert data, and presents analyst-friendly views for investigation and reporting.

The dashboard is designed for learning, portfolio building, and internship preparation. It focuses on clear detection concepts rather than production-scale SIEM complexity.

The Streamlit UI is designed as a premium Grafana-inspired SOC command center with grouped sidebar navigation, a Security Operations Center landing page, executive KPI cards, advanced Plotly visualizations, and cleaner spacing for analyst workflows.

Next-level features include alert correlation, incident grouping, lightweight case management, false positive tracking, allowlist-based suppression, local threat-intel matching, detection coverage tracking, threshold tuning, timeline analysis, attack-chain views, log ingestion gap analysis, and a browser for Sigma-style detection rules.

## Supported Log Sources

- Linux SSH authentication logs
- Web access logs
- Process/security command logs

## Detection Types

- SSH Brute Force
- Successful Login After Failures
- Privileged User Targeting
- Multiple Username Targeting
- Web Recon Scanning
- Sensitive Path Probing
- Suspicious Command Execution
- Reverse Shell Indicator
- Base64 Decode Activity

## Outputs

Primary dashboard outputs:

- `output/alerts.csv`
- `output/alerts.json`
- `output/incidents.csv`
- `output/incidents.json`
- `output/incident_report.md`
- `output/executive_summary.md`
- `output/alert_reviews.csv`
- `output/webhook_notifications.csv`

Configuration files:

- `config/allowlist.csv`
- `config/threat_intel.csv`

Supporting parser outputs:

- `output/failed_ssh_logins.csv`
- `output/failed_ssh_logins.json`
- `output/ssh_failed_login_summary.csv`
- `output/web_access_events.csv`
- `output/web_detection_summary.csv`

## Architecture

The project follows a simple SOC pipeline architecture:

```text
Synthetic Logs
  -> Python Parsers
  -> Rule-Based Detection Logic
  -> Normalized Alerts
  -> Alert Correlation / Incidents
  -> Context Enrichment
  -> Streamlit SOC Dashboard
  -> Analyst Review / Reporting / Notifications
```

Core components:

- **Log sources**: synthetic SSH authentication logs, web access logs, and process/security command activity.
- **Automation layer**: Python scripts parse logs, detect suspicious behavior, calculate risk, and generate CSV/JSON/Markdown outputs.
- **Detection layer**: beginner-friendly Sigma-style YAML rules document the detection logic and MITRE ATT&CK mappings.
- **Context layer**: allowlist/suppression logic, local synthetic threat intelligence, optional IPinfo enrichment, and MITRE ATT&CK mapping.
- **Correlation layer**: related alerts are grouped into higher-level incidents using source IP, alert behavior, and tactic context.
- **Dashboard layer**: Streamlit presents a premium SOC command center with Overview, Alerts, Incidents, Timeline, Attack Chain, MITRE Mapping, AI, Reporting, and Integrations pages.
- **Workflow layer**: analyst review, false positive tracking, ServiceNow-style ticket simulation, webhook notifications, and executive/analyst reports.

The architecture is intentionally local and lightweight. It avoids databases and production services so the project remains easy to run, inspect, and explain in an internship or portfolio setting.

## Dashboard Features

- Alert overview metrics
- Filtering by severity, alert type, log source, MITRE tactic, and MITRE technique ID
- MITRE ATT&CK mapping
- Alert correlation and incident grouping
- Lightweight CSV-based alert review and analyst notes
- False positive reason tracking
- Allowlist and suppression visibility
- Local synthetic threat-intel matching
- Optional AI Analyst Assistant for alert explanation and triage recommendations
- AI SOC Chatbot for asking questions about local alert, incident, report, and review data
- Detection coverage by MITRE technique
- Interactive threshold tuning
- Timeline and attack-chain views
- Log ingestion gap analysis
- Sigma-style rule browser
- Optional IP enrichment using IPinfo
- Downloadable alert data
- Analyst report view

Premium dashboard UX:

- Security Operations Center cover page for portfolio demos and project walkthroughs
- Grouped left-sidebar navigation instead of a crowded top tab row
- Executive command center layout with custom KPI cards
- Advanced Plotly visuals including severity donuts, Sankey flows, MITRE sunburst charts, heatmaps, risk scatter plots, treemaps, timelines, and risk posture gauges
- Cleaner dark SOC theme with polished panels, subtle borders, improved spacing, and reduced Plotly modebar clutter
- Presentation-ready executive summary visuals for portfolio and internship discussions
- ServiceNow-ready ticket simulation for response workflow handoff

Dashboard pages:

- `Security Operations Center`: premium landing page presenting the project as a SOC simulation platform with workflow, KPI, detection coverage, MITRE coverage, and capability sections.
- `Overview`: executive command center with risk posture gauge, severity donut, source treemap, Sankey flow, heatmap, source-IP risk scatter, risk histogram, and MITRE sunburst.
- `Alerts`: searchable/filterable alert queue with CSV download, filter panel, severity cards, source-IP risk view, and alert risk bubble map.
- `Alert Review`: select an alert, set review status, track false positive reason, and save analyst notes.
- `Incidents`: correlated alert groups with incident severity, risk landscape, and summary theme charts.
- `Attack Types`: ranked attack behavior charts, severity distribution, treemap, and risk summary table.
- `MITRE Mapping`: ATT&CK sunburst, top technique chart, tactic/severity heatmap, and grouped mapping table.
- `Timeline`: polished Plotly timeline and alert density by hour.
- `Attack Chain`: source-IP Sankey flow showing possible tactic progression.
- `Detection Coverage`: supported detections mapped to MITRE ATT&CK.
- `Detection Tuning`: threshold sliders that show how alert counts change.
- `Log Gaps`: available fields, missing fields, and recommended logging improvements.
- `Rules Library`: browse Sigma-style YAML rules from `detections/`.
- `Suppressions`: allowlist entries, suppression reasons, and suppressed alert table.
- `Threat Intel`: local synthetic indicator list and matched alerts.
- `IP Enrichment`: optional public-IP enrichment using IPinfo.
- `AI Analyst Assistant`: optional OpenAI-backed or local template-based alert explanation.
- `AI SOC Chatbot`: chat interface for asking questions about local SOC data.
- `Executive Summary`: manager-friendly summary from `output/executive_summary.md`.
- `Analyst Report`: renders `output/incident_report.md` when present.
- `ServiceNow Tickets`: simulated ServiceNow-ready ticket queue for Critical and High alerts.
- `Notifications & Webhooks`: manually send selected Critical/High alerts or incidents to a configured webhook URL, or save mock notifications locally.

## Alert Correlation

Correlation groups related alerts into higher-level incidents. In this project, incidents are grouped using simple beginner-friendly logic such as shared `source_ip`, related behavior, and overlapping tactics.

Generated incident outputs:

```text
output/incidents.csv
output/incidents.json
```

Example incident patterns:

- Successful SSH login after failures plus reverse shell indicator from the same source IP.
- Web reconnaissance plus sensitive path probing from the same source IP.
- Internal SSH noise plus suspicious command execution from the same source IP.

## Case Management And False Positives

The Alert Review tab provides a lightweight CSV-based review workflow. Analysts can select an `alert_id`, set a review status, add notes, and save the result to:

```text
output/alert_reviews.csv
```

Supported review statuses:

- New
- Investigating
- False Positive
- Escalated
- Closed

When an alert is marked `False Positive`, the dashboard records a false positive reason such as `Known internal scanner`, `Admin testing`, `Expected automation`, `User typo`, `Test data`, or `Other`.

Tracking false positives helps identify noisy detections, tune thresholds, and decide what should be allowlisted.

## Allowlist And Suppression

Allowlist entries live in:

```text
config/allowlist.csv
```

Supported allowlist fields:

- `source_ip`
- `username`
- `alert_type`

Suppressed alerts are not deleted. They remain in `output/alerts.csv` and `output/alerts.json` with:

- `suppressed`
- `suppression_reason`

This keeps the workflow transparent while reducing triage noise.

## Local Threat Intelligence

Local synthetic threat intelligence lives in:

```text
config/threat_intel.csv
```

The dashboard matches indicators against alert source IPs and evidence text. Matching alerts include:

- `threat_intel_match`
- `threat_intel_confidence`
- `threat_intel_description`

High-confidence matches increase the sample `risk_score`. All indicators are synthetic lab data.

## Timeline And Attack Chain

The Timeline tab uses alert timestamps to show when activity occurred. The Attack Chain tab groups alerts by source IP and shows possible MITRE tactic progression, such as:

```text
Reconnaissance -> Credential Access -> Initial Access -> Execution -> Command and Control
```

These views are meant to help analysts reason about sequence and behavior, not to prove attribution.

## Detection Coverage And Rules

Detection coverage shows which detections are supported and how they map to MITRE ATT&CK tactics and techniques. The dashboard also includes a Rules Library tab for browsing Sigma-style YAML rules in:

```text
detections/
```

The rules are learning-friendly examples. They are not production-ready SIEM content without tuning and validation.

## Detection Tuning

The Detection Tuning tab includes sliders for common thresholds such as SSH failed attempts, web 404 volume, and minimum risk score. These controls show how alert volume changes as thresholds move.

This is useful for understanding the tradeoff between noisy detections and missed activity.

## Log Ingestion Gap Analysis

The Log Gaps tab summarizes available fields, missing fields, and recommended logging improvements for SSH, web, and process/security logs. This helps explain why strong detections depend on strong telemetry.

## How To Run

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the SSH parser:

```bash
python3 automation/ssh_failed_login_parser.py logs/sample_auth.log
```

Run the web parser:

```bash
python3 automation/web_access_log_parser.py logs/sample_web_access.log
```

Start the Streamlit dashboard:

```bash
streamlit run dashboard/app.py
```

The dashboard loads this alert file by default:

```text
output/alerts.csv
```

Recommended demo flow:

1. Open the `Security Operations Center` landing page.
2. Walk through the `Overview`, `Alerts`, `Incidents`, and `MITRE Mapping` pages.
3. Show `Alert Review` for case management and false-positive tracking.
4. Open `AI SOC Chatbot` or `AI Analyst Assistant` for advisory explanations.
5. Use `ServiceNow Tickets` and `Notifications & Webhooks` to demonstrate response workflow handoff.

## API Enrichment

IP enrichment adds approximate source IP context such as country, region, city, organization, and latitude/longitude. The dashboard uses IPinfo with this URL format:

```text
https://ipinfo.io/<ip>/json
```

The IP Enrichment tab only calls IPinfo when the checkbox named `Enable IP enrichment using IPinfo` is enabled. Private/internal IPs such as `10.x.x.x`, `172.16.x.x` through `172.31.x.x`, and `192.168.x.x` are not sent to IPinfo. If enrichment is unavailable, incomplete, or offline, fields display as `Unknown`.

You can store an optional IPinfo token in `.streamlit/secrets.toml`:

```toml
OPENAI_API_KEY = "your_api_key_here"
IPINFO_TOKEN = "your_ipinfo_token_here"
WEBHOOK_URL = "your_webhook_url_here"
```

Do not hardcode API keys in source code. Do not commit `.streamlit/secrets.toml` to GitHub.

IP geolocation is approximate and should not be treated as exact physical location evidence.

## AI Analyst Assistant

The AI Analyst Assistant tab is optional. It does not perform detections and does not change alert severity, correlation, suppression, or threat-intel matching. Rule-based detections and the normalized alert files remain the source of truth.

The assistant can:

- Explain a selected alert.
- Summarize risk in plain language.
- Suggest analyst review actions.
- List false positive considerations.
- Summarize top incidents.
- Produce an executive-style daily SOC summary.

The prompt instructs the model to use only the provided alert and incident data, avoid inventing evidence, avoid claiming compromise without support, say `insufficient evidence` when needed, and avoid destructive recommendations. Suggested actions should stay in the lane of review, validate, monitor, escalate, tune, or investigate.

To enable OpenAI-backed summaries, add this to `.streamlit/secrets.toml`:

```toml
OPENAI_API_KEY = "your_api_key_here"
IPINFO_TOKEN = "your_ipinfo_token_here"
WEBHOOK_URL = "your_webhook_url_here"
```

If `OPENAI_API_KEY` is missing, the tab still works in local template mode. API calls only happen when `Enable AI assistance` is checked and the analyst clicks `Generate AI Summary`.

## AI SOC Chatbot

The AI SOC Chatbot tab lets an analyst ask questions about the local project data using a chat-style interface. It is designed as an analyst helper, not a replacement for detection logic or human judgment.

It uses these local files:

- `output/alerts.csv`
- `output/incidents.csv`
- `output/incident_report.md`
- `output/executive_summary.md`
- `output/alert_reviews.csv`

The chatbot has two modes:

- **OpenAI mode**: enabled when `OPENAI_API_KEY` exists in `.streamlit/secrets.toml` and `Enable OpenAI-backed chat responses` is checked. It uses local dashboard data for alert, IP, incident, MITRE, false-positive, and recommendation questions. It can also answer general cybersecurity concept questions such as SOC, SIEM, SOAR, MITRE ATT&CK, and false positives.
- **Smart local fallback mode**: used when no API key is present or the API call fails. It answers common SOC questions with pandas logic against the local CSV files, including suspicious IP ranking, brute-force IPs, Critical/High alerts, MITRE technique counts, source IP summaries, false positives, and recommended investigation priorities.

Example questions:

- Which IP is most suspicious?
- Give me IP addresses attempting brute force.
- Which source IPs are involved in brute force?
- Show critical alerts.
- Show high alerts.
- Which alert is most critical?
- Summarize today's top risks.
- Which source IP appears most often?
- Which MITRE technique is most common?
- What should I investigate first?
- Why is this alert high risk?
- Show me false positives.
- Which incidents should be escalated?
- What are the recommended next steps?
- What is SOC?
- What is SIEM?
- What is MITRE ATT&CK?
- What is a false positive?
- What is IP enrichment?

To enable OpenAI mode, add this to `.streamlit/secrets.toml`:

```toml
OPENAI_API_KEY = "your_api_key_here"
IPINFO_TOKEN = "your_ipinfo_token_here"
WEBHOOK_URL = "your_webhook_url_here"
```

Do not commit `.streamlit/secrets.toml` to GitHub. The project `.gitignore` is configured to keep that file local.

Chatbot responses are advisory and should be validated by an analyst. The chatbot does not perform detections, does not modify alerts, and should not be treated as final security judgment.

## Webhook & Email Notifications

The `Notifications & Webhooks` page lets an analyst manually send selected Critical or High alerts/incidents to a configured webhook URL. This can support lightweight notification workflows for testing, email automation, or response handoff.

Webhook behavior:

- Webhooks are never sent automatically.
- The analyst must select an alert or incident, preview the JSON payload, check the confirmation box, and click `Send webhook notification`.
- If `WEBHOOK_URL` is missing, Mock Mode can save a local notification record without sending data externally.
- Notification history is saved to `output/webhook_notifications.csv`.
- Payloads include `email_subject` and `email_body` fields to make Zapier email mapping simple.

Add the webhook URL to `.streamlit/secrets.toml`:

```toml
WEBHOOK_URL = "your_webhook_url_here"
OPENAI_API_KEY = "your_api_key_here"
IPINFO_TOKEN = "your_ipinfo_token_here"
```

Testing and email workflow:

- Use Webhook.site to inspect payloads during testing.
- Use Zapier or Make to receive the webhook and send an email notification.
- In Zapier, map the email Subject field to `email_subject` and the email Body field to `email_body`.
- ServiceNow can also send email notifications after incident creation or ticket routing.

Do not commit `.streamlit/secrets.toml` to GitHub. Avoid sending sensitive data to public webhook URLs; this project uses synthetic lab data only.

## Project Structure

```text
calix-secops-prep/
├── automation/
│   ├── ssh_failed_login_parser.py
│   └── web_access_log_parser.py
├── dashboard/
│   └── app.py
├── detections/
│   ├── *_sigma.yml
│   ├── rules/
│   │   └── *_sigma.yml
│   └── failed_ssh_login_sigma.yml
├── logs/
│   ├── sample_auth.log
│   └── sample_web_access.log
├── output/
│   ├── alerts.csv
│   ├── alerts.json
│   ├── alert_reviews.csv
│   ├── executive_summary.md
│   ├── webhook_notifications.csv
│   ├── incidents.csv
│   ├── incidents.json
│   └── incident_report.md
├── reports/
│   ├── presentation_notes.md
│   └── ssh_bruteforce_incident_report.md
├── requirements.txt
└── README.md
```

## Security Disclaimer

All logs and alerts in this project are synthetic samples. They do not contain real credentials, real private user data, or real company data.

This project is intended for learning, portfolio development, and internship preparation. Do not scan, test, brute force, probe, or otherwise assess systems that you do not own or do not have explicit permission to test.
