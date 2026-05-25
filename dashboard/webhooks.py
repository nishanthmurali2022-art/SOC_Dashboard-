"""Webhook notification payloads, delivery, and history UI."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from config import UNKNOWN, WEBHOOK_HISTORY_COLUMNS
from data import load_csv_if_exists
from secrets_manager import get_webhook_url
from ui_components import page_caption, render_panel_end, render_panel_start

def ensure_webhook_history_file(history_path: Path) -> None:
    """Create webhook notification history CSV if needed."""
    if history_path.exists():
        return

    history_path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(columns=WEBHOOK_HISTORY_COLUMNS).to_csv(history_path, index=False)


@st.cache_data
def load_webhook_history(history_path: str) -> pd.DataFrame:
    """Load previous webhook notification attempts."""
    ensure_webhook_history_file(Path(history_path))
    return pd.read_csv(history_path).fillna("")


def save_webhook_history(history_path: Path, row: dict[str, object]) -> None:
    """Append one webhook notification history row."""
    ensure_webhook_history_file(history_path)
    history_df = pd.read_csv(history_path).fillna("")
    new_row = pd.DataFrame([{column: row.get(column, "") for column in WEBHOOK_HISTORY_COLUMNS}])
    pd.concat([history_df, new_row], ignore_index=True).to_csv(history_path, index=False)
    load_webhook_history.clear()


def first_available(row: pd.Series, columns: list[str], default: str = UNKNOWN) -> str:
    """Read the first non-empty value from a row using candidate column names."""
    for column in columns:
        if column in row.index:
            value = row.get(column)
            if not pd.isna(value) and str(value).strip():
                return str(value)
    return default


def alert_email_fields(payload: dict[str, object]) -> tuple[str, str]:
    """Create Zapier-friendly email subject/body fields for alert notifications."""
    subject = (
        f"[SOC {payload.get('severity', UNKNOWN)}] "
        f"{payload.get('alert_type', UNKNOWN)} from {payload.get('source_ip', UNKNOWN)}"
    )
    body = "\n".join([
        "SOC Alert Notification",
        "",
        f"Alert ID: {payload.get('alert_id', UNKNOWN)}",
        f"Alert Type: {payload.get('alert_type', UNKNOWN)}",
        f"Severity: {payload.get('severity', UNKNOWN)}",
        f"Source IP: {payload.get('source_ip', UNKNOWN)}",
        f"Target User: {payload.get('target_user', UNKNOWN)}",
        f"Risk Score: {payload.get('risk_score', UNKNOWN)}",
        "",
        "MITRE Mapping:",
        f"Tactic: {payload.get('mitre_tactic', UNKNOWN)}",
        f"Technique: {payload.get('mitre_technique', UNKNOWN)}",
        f"Technique ID: {payload.get('mitre_id', UNKNOWN)}",
        "",
        "Description:",
        str(payload.get("description", UNKNOWN)),
        "",
        "Recommended Action:",
        str(payload.get("recommended_action", UNKNOWN)),
        "",
        f"Dashboard Context: {payload.get('dashboard_context', UNKNOWN)}",
    ])
    return subject[:120], body


def incident_email_fields(payload: dict[str, object]) -> tuple[str, str]:
    """Create Zapier-friendly email subject/body fields for incident notifications."""
    subject = (
        f"[SOC {payload.get('highest_severity', UNKNOWN)} Incident] "
        f"{payload.get('incident_id', UNKNOWN)} from {payload.get('source_ip', UNKNOWN)}"
    )
    body = "\n".join([
        "SOC Incident Notification",
        "",
        f"Incident ID: {payload.get('incident_id', UNKNOWN)}",
        f"Source IP: {payload.get('source_ip', UNKNOWN)}",
        f"Highest Severity: {payload.get('highest_severity', UNKNOWN)}",
        f"Max Risk Score: {payload.get('max_risk_score', UNKNOWN)}",
        f"Related Alert IDs: {payload.get('related_alert_ids', UNKNOWN)}",
        f"Alert Types: {payload.get('alert_types', UNKNOWN)}",
        "",
        "MITRE Mapping:",
        f"Tactics: {payload.get('mitre_tactics', UNKNOWN)}",
        f"Techniques: {payload.get('mitre_techniques', UNKNOWN)}",
        "",
        "Incident Summary:",
        str(payload.get("incident_summary", UNKNOWN)),
        "",
        "Recommended Action:",
        str(payload.get("recommended_action", UNKNOWN)),
        "",
        f"Dashboard Context: {payload.get('dashboard_context', UNKNOWN)}",
    ])
    return subject[:120], body


def build_alert_webhook_payload(row: pd.Series) -> dict[str, object]:
    """Build a SOC alert webhook payload from an alert row."""
    payload = {
        "alert_id": first_available(row, ["alert_id"]),
        "alert_type": first_available(row, ["alert_type"]),
        "severity": first_available(row, ["severity"]),
        "source_ip": first_available(row, ["source_ip"]),
        "target_user": first_available(row, ["target_user", "username", "user"]),
        "risk_score": first_available(row, ["risk_score"], "0"),
        "mitre_tactic": first_available(row, ["mitre_tactic"]),
        "mitre_technique": first_available(row, ["mitre_technique"]),
        "mitre_id": first_available(row, ["mitre_id"]),
        "description": first_available(row, ["description", "summary", "evidence"]),
        "recommended_action": first_available(
            row,
            ["recommended_action"],
            "Review the alert evidence, validate source/user context, and escalate if activity is unauthorized.",
        ),
        "dashboard_context": "SecOps Alert Triage Dashboard",
        "notification_type": "SOC Alert",
    }
    subject, body = alert_email_fields(payload)
    payload["email_subject"] = subject
    payload["email_body"] = body
    return payload


def build_incident_webhook_payload(row: pd.Series) -> dict[str, object]:
    """Build a SOC incident webhook payload from an incident row."""
    payload = {
        "incident_id": first_available(row, ["incident_id"]),
        "source_ip": first_available(row, ["source_ip"]),
        "related_alert_ids": first_available(row, ["related_alert_ids"]),
        "alert_types": first_available(row, ["alert_types"]),
        "highest_severity": first_available(row, ["highest_severity", "severity"]),
        "max_risk_score": first_available(row, ["max_risk_score", "risk_score"], "0"),
        "mitre_tactics": first_available(row, ["mitre_tactics"]),
        "mitre_techniques": first_available(row, ["mitre_techniques"]),
        "incident_summary": first_available(row, ["incident_summary", "summary"]),
        "recommended_action": first_available(
            row,
            ["recommended_action"],
            "Review related alerts, validate evidence, and escalate if the activity is unauthorized.",
        ),
        "dashboard_context": "SecOps Alert Triage Dashboard",
        "notification_type": "SOC Incident",
    }
    subject, body = incident_email_fields(payload)
    payload["email_subject"] = subject
    payload["email_body"] = body
    return payload


def post_webhook_notification(webhook_url: str, payload: dict[str, object]) -> tuple[str, int | str, str]:
    """POST a webhook payload with timeout and clear error handling."""
    try:
        import requests
    except ImportError:
        return "Failed", "", "The requests package is not installed. Run pip install -r requirements.txt."

    try:
        response = requests.post(webhook_url, json=payload, timeout=8)
    except requests.exceptions.Timeout:
        return "Failed", "", "Webhook request timed out after 8 seconds."
    except requests.exceptions.ConnectionError as exc:
        return "Failed", "", f"Connection error: {exc}"
    except requests.exceptions.RequestException as exc:
        return "Failed", "", f"Request failed: {exc}"

    response_text = response.text[:500] if response.text else ""
    if 200 <= response.status_code < 300:
        return "Sent", response.status_code, response_text

    return "Failed", response.status_code, response_text or f"Non-2xx response: {response.status_code}"


def render_notifications_webhooks_tab(alerts_df: pd.DataFrame, incidents_path: Path, history_path: Path) -> None:
    """Send selected alerts/incidents to a configured webhook URL."""
    st.subheader("Notifications & Webhooks")
    page_caption("Manual webhook notifications for Critical/High SOC alerts and correlated incidents.")

    webhook_url = get_webhook_url()
    webhook_configured = bool(webhook_url)
    if webhook_configured:
        st.success("WEBHOOK_URL is configured in Streamlit secrets. Notifications will only send when you click the send button.")
    else:
        st.warning(
            "WEBHOOK_URL is not configured. Add `WEBHOOK_URL = \"your_webhook_url_here\"` to `.streamlit/secrets.toml` "
            "to send real notifications. Mock Mode is available for local testing."
        )

    incidents_df = load_csv_if_exists(str(incidents_path))
    source_type = st.radio("Source type", ["Alert", "Incident"], horizontal=True)

    payload: dict[str, object] | None = None
    source_id = UNKNOWN
    severity = UNKNOWN
    if source_type == "Alert":
        if alerts_df.empty or "alert_id" not in alerts_df.columns:
            st.error("Alert data is missing or does not include alert_id.")
        else:
            candidate_df = alerts_df[alerts_df["severity"].isin(["Critical", "High"])] if "severity" in alerts_df.columns else alerts_df
            if candidate_df.empty:
                st.info("No Critical or High alerts are available for webhook notification.")
            else:
                selected_id = st.selectbox("Alert ID", candidate_df["alert_id"].astype(str).tolist())
                selected_row = candidate_df[candidate_df["alert_id"].astype(str) == selected_id].iloc[0]
                payload = build_alert_webhook_payload(selected_row)
                source_id = str(payload["alert_id"])
                severity = str(payload["severity"])
    else:
        if incidents_df is None or incidents_df.empty or "incident_id" not in incidents_df.columns:
            st.error("Incident data is missing or does not include incident_id. Generate output/incidents.csv first.")
        else:
            severity_column = "highest_severity" if "highest_severity" in incidents_df.columns else "severity"
            candidate_df = (
                incidents_df[incidents_df[severity_column].isin(["Critical", "High"])]
                if severity_column in incidents_df.columns
                else incidents_df
            )
            if candidate_df.empty:
                st.info("No Critical or High incidents are available for webhook notification.")
            else:
                selected_id = st.selectbox("Incident ID", candidate_df["incident_id"].astype(str).tolist())
                selected_row = candidate_df[candidate_df["incident_id"].astype(str) == selected_id].iloc[0]
                payload = build_incident_webhook_payload(selected_row)
                source_id = str(payload["incident_id"])
                severity = str(payload["highest_severity"])

    render_panel_start("Webhook Payload Preview")
    if payload is None:
        st.info("Select a Critical or High alert/incident to preview the payload.")
    else:
        st.json(payload)
    render_panel_end()

    mock_mode = st.checkbox(
        "Mock Mode - save notification locally without sending externally",
        value=not webhook_configured,
        key=f"webhook_mock_mode_{webhook_configured}",
    )
    if webhook_configured and mock_mode:
        st.warning("Mock Mode is enabled, so this will not send to Zapier. Turn Mock Mode off to send a real webhook.")
    confirm_send = st.checkbox("I understand this will send data to my configured webhook URL.")

    if st.button("Send webhook notification"):
        if payload is None:
            st.error("No payload is available to send.")
        elif not mock_mode and not webhook_configured:
            st.error("WEBHOOK_URL is missing. Enable Mock Mode or add WEBHOOK_URL to Streamlit secrets.")
        elif not mock_mode and not confirm_send:
            st.error("Please confirm that you understand data will be sent to your configured webhook URL.")
        else:
            if mock_mode:
                status, response_code, response_text = "Mocked", "", "Mock notification saved locally. No external webhook call was made."
            else:
                status, response_code, response_text = post_webhook_notification(str(webhook_url), payload)

            save_webhook_history(
                history_path,
                {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "source_type": source_type,
                    "source_id": source_id,
                    "severity": severity,
                    "notification_type": payload.get("notification_type", UNKNOWN),
                    "webhook_configured": webhook_configured,
                    "status": status,
                    "response_code": response_code,
                    "response_text": response_text,
                },
            )
            if status in ["Sent", "Mocked"]:
                st.success(response_text or "Webhook notification sent.")
            else:
                st.error(response_text or "Webhook notification failed.")

    st.subheader("Email Workflow")
    st.info(
        "Webhook.site can be used to inspect test payloads. Zapier or Make can receive this webhook and send an email. "
        "ServiceNow can also send email notifications after incident creation. Avoid sending sensitive data to public webhook URLs."
    )

    st.subheader("Notification History")
    history_df = load_webhook_history(str(history_path))
    st.dataframe(history_df.sort_values("timestamp", ascending=False), width="stretch", hide_index=True)
