"""Shared dashboard constants and paths."""

from __future__ import annotations

from pathlib import Path

import plotly.express as px
import plotly.graph_objects as go
import streamlit as st


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ALERTS_PATH = PROJECT_ROOT / "output" / "alerts.csv"
DEFAULT_INCIDENTS_PATH = PROJECT_ROOT / "output" / "incidents.csv"
DEFAULT_REPORT_PATH = PROJECT_ROOT / "output" / "incident_report.md"
DEFAULT_EXECUTIVE_SUMMARY_PATH = PROJECT_ROOT / "output" / "executive_summary.md"
DEFAULT_REVIEWS_PATH = PROJECT_ROOT / "output" / "alert_reviews.csv"
DEFAULT_TICKETS_PATH = PROJECT_ROOT / "output" / "servicenow_tickets.csv"
DEFAULT_WEBHOOK_HISTORY_PATH = PROJECT_ROOT / "output" / "webhook_notifications.csv"
DEFAULT_THREAT_INTEL_PATH = PROJECT_ROOT / "config" / "threat_intel.csv"
DEFAULT_ALLOWLIST_PATH = PROJECT_ROOT / "config" / "allowlist.csv"
DETECTIONS_DIR = PROJECT_ROOT / "detections" / "rules"
UNKNOWN = "Unknown"
ENRICHMENT_FIELDS = ["country", "region", "city", "org", "loc"]
REVIEW_STATUSES = ["New", "Investigating", "False Positive", "Escalated", "Closed"]
FALSE_POSITIVE_REASONS = [
    "Known internal scanner",
    "Admin testing",
    "Expected automation",
    "User typo",
    "Test data",
    "Other",
]
SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
SEVERITY_COLORS = {
    "Critical": "#f2495c",
    "High": "#ff9830",
    "Medium": "#f2cc0c",
    "Low": "#73bf69",
}
PLOTLY_TEMPLATE = "plotly_dark"
SOC_COLORS = {
    "bg": "#070b12",
    "panel": "#0d1420",
    "panel_2": "#101a2a",
    "border": "#243447",
    "muted": "#94a3b8",
    "text": "#e5edf8",
    "blue": "#5794f2",
    "cyan": "#2dd4bf",
    "green": "#73bf69",
    "yellow": "#f2cc0c",
    "orange": "#ff9830",
    "red": "#f2495c",
    "purple": "#b877f2",
}
CHART_CONFIG = {
    "displayModeBar": False,
    "responsive": True,
}
ALERT_SCHEMA_COLUMNS = [
    "alert_id",
    "first_seen",
    "last_seen",
    "log_source",
    "source_ip",
    "username",
    "alert_type",
    "severity",
    "risk_score",
    "event_count",
    "summary",
    "mitre_tactic",
    "mitre_technique",
    "mitre_id",
    "evidence",
    "suppressed",
    "suppression_reason",
    "threat_intel_match",
    "threat_intel_confidence",
    "threat_intel_description",
]
WEBHOOK_HISTORY_COLUMNS = [
    "timestamp",
    "source_type",
    "source_id",
    "severity",
    "notification_type",
    "webhook_configured",
    "status",
    "response_code",
    "response_text",
]
DETECTION_COVERAGE = [
    {
        "detection": "SSH Brute Force",
        "log_source": "ssh_auth",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "Brute Force",
        "mitre_id": "T1110",
    },
    {
        "detection": "Successful Login After Failures",
        "log_source": "ssh_auth",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "Brute Force",
        "mitre_id": "T1110",
    },
    {
        "detection": "Privileged User Targeting",
        "log_source": "ssh_auth",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "Brute Force",
        "mitre_id": "T1110",
    },
    {
        "detection": "Multiple Username Targeting",
        "log_source": "ssh_auth",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "Brute Force",
        "mitre_id": "T1110",
    },
    {
        "detection": "Web Recon Scanning",
        "log_source": "web_access",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "Active Scanning",
        "mitre_id": "T1595",
    },
    {
        "detection": "Sensitive Path Probing",
        "log_source": "web_access",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "Search Open Websites/Domains",
        "mitre_id": "T1593",
    },
    {
        "detection": "Suspicious Command Execution",
        "log_source": "process_security",
        "mitre_tactic": "Execution",
        "mitre_technique": "Command and Scripting Interpreter",
        "mitre_id": "T1059",
    },
    {
        "detection": "Reverse Shell Indicator",
        "log_source": "process_security",
        "mitre_tactic": "Execution",
        "mitre_technique": "Unix Shell",
        "mitre_id": "T1059.004",
    },
    {
        "detection": "Base64 Decode Activity",
        "log_source": "process_security",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "Deobfuscate/Decode Files or Information",
        "mitre_id": "T1140",
    },
]

