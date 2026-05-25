"""AI assistant and local SOC chatbot helpers."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import streamlit as st

from config import SEVERITY_ORDER, UNKNOWN
from data import load_csv_if_exists, load_report, load_reviews
from secrets_manager import get_openai_api_key

def local_alert_summary(alert: dict[str, object]) -> dict[str, object]:
    """Create a template-based analyst summary when AI is disabled or unavailable."""
    severity = str(alert.get("severity", UNKNOWN))
    alert_type = str(alert.get("alert_type", UNKNOWN))
    source_ip = str(alert.get("source_ip", UNKNOWN))
    mitre_id = str(alert.get("mitre_id", UNKNOWN))
    risk_score = str(alert.get("risk_score", UNKNOWN))

    return {
        "summary": f"{alert_type} was observed from {source_ip} with {severity} severity.",
        "risk_explanation": (
            f"The alert has risk score {risk_score} and maps to MITRE technique {mitre_id}. "
            "Review the alert evidence before making any conclusion about compromise."
        ),
        "recommended_actions": [
            "Review the alert evidence and related logs.",
            "Validate whether the source IP, user, or command is expected.",
            "Escalate if activity is unauthorized or repeats across log sources.",
        ],
        "false_positive_considerations": [
            "Known admin activity or expected automation may explain the alert.",
            "Check allowlist and prior analyst review notes.",
            "Use insufficient evidence when context is missing.",
        ],
        "analyst_priority": severity,
    }


def build_ai_prompt(
    alert: dict[str, object],
    incidents: list[dict[str, object]],
    daily_context: dict[str, object],
) -> str:
    """Build a grounded prompt for alert explanation only."""
    return json.dumps(
        {
            "task": (
                "Explain the selected SOC alert, summarize related incidents, and produce an executive-style daily SOC summary. "
                "Use only the supplied data. Do not invent evidence. Do not claim compromise unless the supplied data supports it. "
                "Say 'insufficient evidence' when needed. Do not recommend destructive actions. Recommended actions must be review, "
                "validate, monitor, escalate, tune, or investigate."
            ),
            "selected_alert": alert,
            "top_incidents": incidents[:5],
            "daily_context": daily_context,
            "required_json_fields": [
                "summary",
                "risk_explanation",
                "recommended_actions",
                "false_positive_considerations",
                "analyst_priority",
                "incident_summary",
                "executive_daily_summary",
            ],
        },
        default=str,
    )


def safe_text(row: pd.Series | dict[str, object], column: str, default: str = UNKNOWN) -> str:
    """Read a value from a row without failing when a column is missing."""
    value = row.get(column, default)
    if pd.isna(value):
        return default
    return str(value)


def severity_value(severity: object) -> int:
    """Convert a severity label into a sortable number."""
    return SEVERITY_ORDER.get(str(severity).title(), 0)


def format_alert_lines(df: pd.DataFrame, limit: int = 8) -> str:
    """Format alert rows as compact Markdown bullets."""
    if df.empty:
        return "No matching alerts were found."

    lines = []
    for _, row in df.head(limit).iterrows():
        action = safe_text(row, "recommended_action", "")
        action_text = f" Recommended action: {action}" if action and action != UNKNOWN else ""
        lines.append(
            "- "
            f"`{safe_text(row, 'alert_id')}` | {safe_text(row, 'alert_type')} | "
            f"IP `{safe_text(row, 'source_ip')}` | {safe_text(row, 'severity')} | "
            f"risk `{safe_text(row, 'risk_score', '0')}` | MITRE `{safe_text(row, 'mitre_id')}`."
            f"{action_text}"
        )
    return "\n".join(lines)


def load_soc_context(
    alerts_df: pd.DataFrame,
    incidents_path: Path,
    report_path: Path,
    executive_summary_path: Path,
    reviews_path: Path,
) -> dict[str, object]:
    """Collect local SOC data for chatbot grounding."""
    incidents_df = load_csv_if_exists(str(incidents_path))
    reviews_df = load_reviews(str(reviews_path))
    incident_report = load_report(str(report_path)) or ""
    executive_summary = load_report(str(executive_summary_path)) or ""

    summary_stats: dict[str, object] = {"total_alerts": int(len(alerts_df))}
    if "severity" in alerts_df.columns:
        summary_stats["critical_alerts"] = int((alerts_df["severity"] == "Critical").sum())
        summary_stats["high_alerts"] = int((alerts_df["severity"] == "High").sum())
    if "source_ip" in alerts_df.columns:
        summary_stats["top_source_ips"] = alerts_df["source_ip"].value_counts().head(5).to_dict()
    if "mitre_id" in alerts_df.columns:
        summary_stats["top_mitre_ids"] = alerts_df["mitre_id"].value_counts().head(5).to_dict()
    if "alert_type" in alerts_df.columns:
        summary_stats["top_alert_types"] = alerts_df["alert_type"].value_counts().head(5).to_dict()

    return {
        "alerts": alerts_df.fillna("").to_dict(orient="records"),
        "incidents": [] if incidents_df is None else incidents_df.fillna("").to_dict(orient="records"),
        "alert_reviews": reviews_df.fillna("").to_dict(orient="records"),
        "incident_report": incident_report[:4000],
        "executive_summary": executive_summary[:4000],
        "summary_stats": summary_stats,
    }


def build_chat_context(
    alerts_df: pd.DataFrame,
    incidents_path: Path,
    report_path: Path,
    executive_summary_path: Path,
    reviews_path: Path,
) -> dict[str, object]:
    """Backward-compatible wrapper for the SOC chatbot context builder."""
    return load_soc_context(alerts_df, incidents_path, report_path, executive_summary_path, reviews_path)


def get_most_suspicious_ips(alerts_df: pd.DataFrame) -> pd.DataFrame:
    """Rank source IPs using severity, risk score, alert volume, and threat intel matches."""
    required = {"source_ip"}
    if alerts_df.empty or not required.issubset(alerts_df.columns):
        return pd.DataFrame()

    working_df = alerts_df.copy()
    if "risk_score" not in working_df.columns:
        working_df["risk_score"] = 0
    if "severity" not in working_df.columns:
        working_df["severity"] = UNKNOWN
    if "threat_intel_match" not in working_df.columns:
        working_df["threat_intel_match"] = False
    if "alert_type" not in working_df.columns:
        working_df["alert_type"] = UNKNOWN

    working_df["severity_points"] = working_df["severity"].map(severity_value)
    working_df["critical_high"] = working_df["severity"].isin(["Critical", "High"]).astype(int)
    working_df["ti_points"] = working_df["threat_intel_match"].astype(bool).astype(int)

    grouped = (
        working_df.groupby("source_ip")
        .agg(
            alert_count=("source_ip", "size"),
            max_risk_score=("risk_score", "max"),
            avg_risk_score=("risk_score", "mean"),
            critical_high_alerts=("critical_high", "sum"),
            highest_severity_points=("severity_points", "max"),
            threat_intel_matches=("ti_points", "sum"),
            alert_types=("alert_type", lambda values: ", ".join(sorted(set(values.astype(str)))) if "alert_type" in working_df.columns else UNKNOWN),
        )
        .reset_index()
    )
    grouped["suspicion_score"] = (
        grouped["max_risk_score"]
        + grouped["critical_high_alerts"] * 12
        + grouped["alert_count"] * 4
        + grouped["highest_severity_points"] * 5
        + grouped["threat_intel_matches"] * 15
    )
    return grouped.sort_values(["suspicion_score", "max_risk_score", "alert_count"], ascending=False)


def get_bruteforce_ips(alerts_df: pd.DataFrame) -> pd.DataFrame:
    """Return alerts related to brute force and credential guessing behavior."""
    if alerts_df.empty or "alert_type" not in alerts_df.columns:
        return pd.DataFrame()

    pattern = "brute force|failed login|successful login after failures|multiple username"
    return alerts_df[alerts_df["alert_type"].fillna("").astype(str).str.lower().str.contains(pattern, regex=True)]


def get_critical_alerts(alerts_df: pd.DataFrame) -> pd.DataFrame:
    """Return Critical alerts when the severity column is available."""
    if alerts_df.empty or "severity" not in alerts_df.columns:
        return pd.DataFrame()
    return alerts_df[alerts_df["severity"].fillna("").astype(str).str.title() == "Critical"]


def explain_security_concept(question: str) -> str | None:
    """Explain common SOC concepts without requiring an OpenAI API key."""
    q = question.lower()
    concept_answers = [
        (
            ["what is soc", "define soc", "security operations center"],
            "A SOC, or Security Operations Center, is the team and process used to monitor security events, triage alerts, investigate suspicious activity, and coordinate response. In this project, the dashboard simulates SOC alert triage using synthetic SSH, web, and process logs.",
        ),
        (
            ["what is siem", "define siem"],
            "A SIEM, or Security Information and Event Management platform, collects logs from many systems, normalizes them, applies detection rules, and helps analysts investigate alerts from one place.",
        ),
        (
            ["what is soar", "define soar"],
            "SOAR means Security Orchestration, Automation, and Response. It helps automate repeatable SOC workflows such as enrichment, ticket creation, notification, and response playbooks.",
        ),
        (
            ["mitre att&ck", "mitre attack", "what is mitre"],
            "MITRE ATT&CK is a knowledge base of adversary tactics and techniques. SOC teams use it to map raw behavior, such as brute force attempts, to attacker objectives like Credential Access. This dashboard maps alerts to MITRE IDs such as T1110.",
        ),
        (
            ["false positive", "false-positive"],
            "A false positive is an alert that matched detection logic but does not represent malicious or unauthorized activity. Tracking false positive reasons helps tune rules, improve allowlists, and reduce alert fatigue.",
        ),
        (
            ["alert triage", "what is triage"],
            "Alert triage is the process of sorting alerts by urgency, validating evidence, checking context, and deciding whether to close, tune, monitor, investigate, or escalate.",
        ),
        (
            ["incident response", "what is ir"],
            "Incident response is the structured process for validating, containing, investigating, eradicating, and recovering from a security incident. In this dashboard, incidents are correlated groups of related alerts.",
        ),
        (
            ["brute force", "bruteforce"],
            "A brute force attack is repeated login guessing against one or more accounts. In SSH logs, it usually appears as many failed password attempts from the same source IP, sometimes followed by a successful login.",
        ),
        (
            ["ip enrichment", "geolocation"],
            "IP enrichment adds context to an IP address, such as country, region, city, organization, or coordinates. It is useful for triage, but geolocation is approximate and should not be treated as exact physical-location evidence.",
        ),
        (
            ["threat intelligence", "threat intel", "ioc"],
            "Threat intelligence is context about suspicious indicators, behaviors, tools, or infrastructure. In this project, synthetic local indicators can raise risk scores when alert evidence matches known lab indicators.",
        ),
    ]

    for triggers, answer in concept_answers:
        if any(trigger in q for trigger in triggers):
            return answer
    return None


def answer_with_local_fallback(
    question: str,
    alerts_df: pd.DataFrame,
    incidents_df: pd.DataFrame | None,
    reviews_df: pd.DataFrame | None,
) -> str:
    """Answer common SOC questions with local pandas logic."""
    question_lower = question.lower()

    if alerts_df.empty:
        return "Alert data is not available."

    asks_for_data = any(
        term in question_lower
        for term in ["list", "show", "give me", "which", "source ip", "source ips", "ip address", "ip addresses", "alerts"]
    )
    asks_for_concept = question_lower.startswith(("what is", "what's", "define", "explain "))
    if asks_for_concept and not asks_for_data:
        concept_answer = explain_security_concept(question)
        if concept_answer:
            return concept_answer

    if any(term in question_lower for term in ["most suspicious", "riskiest ip", "suspicious source", "risky source"]):
        suspicious_df = get_most_suspicious_ips(alerts_df)
        if suspicious_df.empty:
            return "I could not rank suspicious IPs because source IP data is missing."
        top_lines = []
        for _, row in suspicious_df.head(5).iterrows():
            top_lines.append(
                "- "
                f"`{safe_text(row, 'source_ip')}` scored `{safe_text(row, 'suspicion_score', '0')}` because it has "
                f"{safe_text(row, 'alert_count', '0')} alert(s), max risk `{safe_text(row, 'max_risk_score', '0')}`, "
                f"{safe_text(row, 'critical_high_alerts', '0')} Critical/High alert(s), and "
                f"{safe_text(row, 'threat_intel_matches', '0')} threat-intel match(es). "
                f"Alert types: {safe_text(row, 'alert_types')}."
            )
        return "Most suspicious source IPs:\n" + "\n".join(top_lines)

    if any(term in question_lower for term in ["brute force", "bruteforce", "failed login", "credential attack"]):
        brute_df = get_bruteforce_ips(alerts_df)
        if brute_df.empty:
            return "No brute-force or failed-login related alerts were found in the current alert data."
        columns = ["alert_id", "source_ip", "alert_type", "severity", "risk_score", "mitre_id"]
        return "Brute-force and credential-attack related alerts:\n" + format_alert_lines(brute_df[columns if set(columns).issubset(brute_df.columns) else brute_df.columns], 12)

    if "critical" in question_lower:
        critical_df = get_critical_alerts(alerts_df)
        if critical_df.empty:
            return "No Critical severity alerts are present in the current alert data."
        return "Critical alerts:\n" + format_alert_lines(critical_df.sort_values("risk_score", ascending=False) if "risk_score" in critical_df.columns else critical_df, 12)

    if "high" in question_lower and "highlight" not in question_lower:
        if "severity" not in alerts_df.columns:
            return "High severity alerts cannot be listed because the severity column is missing."
        high_df = alerts_df[alerts_df["severity"].fillna("").astype(str).str.title() == "High"]
        if high_df.empty:
            return "No High severity alerts are present in the current alert data."
        return "High severity alerts:\n" + format_alert_lines(high_df.sort_values("risk_score", ascending=False) if "risk_score" in high_df.columns else high_df, 12)

    if "mitre" in question_lower or "technique" in question_lower:
        if "mitre_id" not in alerts_df.columns:
            return "MITRE technique data is not available because the mitre_id column is missing."
        group_columns = ["mitre_id"]
        if "mitre_technique" in alerts_df.columns:
            group_columns.append("mitre_technique")
        counts = alerts_df.groupby(group_columns).size().reset_index(name="count").sort_values("count", ascending=False)
        lines = []
        for _, row in counts.head(8).iterrows():
            technique = f" ({safe_text(row, 'mitre_technique')})" if "mitre_technique" in counts.columns else ""
            lines.append(f"- `{safe_text(row, 'mitre_id')}`{technique}: {safe_text(row, 'count', '0')} alert(s)")
        return "Top MITRE techniques in the current alert data:\n" + "\n".join(lines)

    if "source ip" in question_lower or "source ips" in question_lower or "ip address" in question_lower or "ip addresses" in question_lower:
        suspicious_df = get_most_suspicious_ips(alerts_df)
        if suspicious_df.empty:
            return "Source IP data is not available."
        lines = []
        for _, row in suspicious_df.head(8).iterrows():
            lines.append(
                f"- `{safe_text(row, 'source_ip')}`: {safe_text(row, 'alert_count', '0')} alert(s), "
                f"max risk `{safe_text(row, 'max_risk_score', '0')}`, Critical/High `{safe_text(row, 'critical_high_alerts', '0')}`"
            )
        return "Source IP summary:\n" + "\n".join(lines)

    if "false positive" in question_lower or "false positives" in question_lower:
        explanation = explain_security_concept("what is false positive") or ""
        if reviews_df is None or reviews_df.empty or "status" not in reviews_df.columns:
            return f"{explanation}\n\nNo false positives have been recorded in `output/alert_reviews.csv` yet."
        fp_df = reviews_df[reviews_df["status"].fillna("").astype(str) == "False Positive"]
        if fp_df.empty:
            return f"{explanation}\n\nNo false positives have been recorded in `output/alert_reviews.csv` yet."
        reason_col = "false_positive_reason" if "false_positive_reason" in fp_df.columns else "status"
        reason_counts = fp_df[reason_col].replace("", "Unspecified").value_counts()
        lines = [f"- {reason}: {count}" for reason, count in reason_counts.items()]
        return f"{explanation}\n\nFalse positives by reason:\n" + "\n".join(lines)

    if any(term in question_lower for term in ["investigate first", "recommended next", "next steps", "priority", "prioritize"]):
        working_df = alerts_df.copy()
        if "risk_score" not in working_df.columns:
            working_df["risk_score"] = 0
        if "severity" not in working_df.columns:
            working_df["severity"] = UNKNOWN
        if "alert_type" not in working_df.columns:
            working_df["alert_type"] = UNKNOWN
        if "threat_intel_match" not in working_df.columns:
            working_df["threat_intel_match"] = False

        priority_terms = "successful login after failures|suspicious command execution|reverse shell"
        working_df["priority_points"] = (
            working_df["severity"].map(severity_value) * 20
            + pd.to_numeric(working_df["risk_score"], errors="coerce").fillna(0)
            + working_df["alert_type"].astype(str).str.lower().str.contains(priority_terms, regex=True).astype(int) * 25
            + working_df["threat_intel_match"].astype(bool).astype(int) * 20
        )
        top_df = working_df.sort_values(["priority_points", "risk_score"], ascending=False).head(5)
        return (
            "Recommended investigation order:\n"
            + format_alert_lines(top_df, 5)
            + "\n\nStart by validating the highest-risk evidence, checking related incidents, reviewing affected accounts, and escalating if activity is unauthorized."
        )

    if "incident" in question_lower and ("escalate" in question_lower or "escalated" in question_lower or "which" in question_lower):
        if incidents_df is None or incidents_df.empty:
            return "Incident data is not available, but Critical and High alerts should be reviewed first."
        risk_column = "max_risk_score" if "max_risk_score" in incidents_df.columns else None
        top_incidents = incidents_df.sort_values(risk_column, ascending=False).head(5) if risk_column else incidents_df.head(5)
        lines = []
        for _, row in top_incidents.iterrows():
            lines.append(
                f"- `{safe_text(row, 'incident_id')}` from `{safe_text(row, 'source_ip')}` | "
                f"{safe_text(row, 'highest_severity')} | max risk `{safe_text(row, 'max_risk_score', '0')}`. "
                f"{safe_text(row, 'incident_summary', 'No summary available')}"
            )
        return "Incidents to consider for escalation:\n" + "\n".join(lines)

    if "why" in question_lower and "risk" in question_lower:
        working_df = alerts_df.copy()
        if "risk_score" not in working_df.columns:
            working_df["risk_score"] = 0
        top = working_df.sort_values("risk_score", ascending=False).iloc[0]
        return (
            f"The highest-risk alert is `{safe_text(top, 'alert_id')}` because it is `{safe_text(top, 'severity')}`, "
            f"has risk score `{safe_text(top, 'risk_score', '0')}`, maps to `{safe_text(top, 'mitre_id')}`, "
            f"and has evidence: {safe_text(top, 'evidence', 'insufficient evidence')}."
        )

    if "top risks" in question_lower or "summary" in question_lower or "recommended next steps" in question_lower:
        critical = int((alerts_df["severity"] == "Critical").sum()) if "severity" in alerts_df.columns else 0
        high = int((alerts_df["severity"] == "High").sum()) if "severity" in alerts_df.columns else 0
        top_types = ", ".join(alerts_df["alert_type"].value_counts().head(3).index.tolist()) if "alert_type" in alerts_df.columns else UNKNOWN
        return (
            f"Today's top risks are {critical} critical alerts and {high} high alerts. "
            f"Most common alert themes: {top_types}. Recommended actions: review critical alerts, validate related incidents, "
            "monitor repeated source IPs, and tune noisy suppressed/false-positive patterns."
        )

    severity_counts = alerts_df["severity"].value_counts().to_dict() if "severity" in alerts_df.columns else {}
    return (
        "Try asking a specific SOC question such as `Which IP is most suspicious?`, `List brute force IPs`, "
        "`Show critical alerts`, `What should I investigate first?`, `Explain MITRE ATT&CK`, or `What is SOC?` "
        f"Current severity counts: {severity_counts}."
    )


def build_chat_prompt(question: str, context: dict[str, object]) -> str:
    """Build a safe prompt that allows local-data answers and basic security education."""
    return json.dumps(
        {
            "instructions": (
                "You are an AI SOC Chatbot for a synthetic SecOps dashboard. "
                "Use local dashboard data when the question is about alerts, IPs, incidents, MITRE counts, false positives, or recommendations. "
                "Use general cybersecurity knowledge when the question asks concepts like 'What is SOC?', 'What is MITRE?', "
                "'What is false positive?', 'What is SIEM?', or similar education questions. "
                "Do not invent alert IDs, IPs, incidents, or evidence. If local data is missing, say so clearly. "
                "Do not claim compromise unless the evidence clearly supports it. Recommended actions should be safe analyst actions: "
                "review, validate, escalate, monitor, tune, or investigate. Keep answers specific, concise, and analyst-friendly."
            ),
            "analyst_question": question,
            "soc_data": context,
        },
        default=str,
    )


@st.cache_data(show_spinner=False)
def call_openai_chatbot(prompt: str, _api_key: str) -> str:
    """Call OpenAI for chatbot responses only after user submits a chat message."""
    from openai import OpenAI

    client = OpenAI(api_key=_api_key)
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {
                "role": "system",
                "content": "You are an AI SOC Chatbot. You answer only from supplied local SOC data and provide advisory analyst assistance.",
            },
            {"role": "user", "content": prompt},
        ],
        temperature=0.2,
    )
    return response.choices[0].message.content or "No response generated."


def answer_with_openai(question: str, context: dict[str, object]) -> str:
    """Answer a chatbot question with OpenAI when a Streamlit secret is configured."""
    api_key = get_openai_api_key()
    if not api_key:
        raise ValueError("OPENAI_API_KEY was not found in Streamlit secrets.")

    return call_openai_chatbot(build_chat_prompt(question, context), api_key)


def local_chatbot_answer(question: str, alerts_df: pd.DataFrame, incidents_path: Path, reviews_path: Path) -> str:
    """Backward-compatible wrapper for local chatbot answers."""
    incidents_df = load_csv_if_exists(str(incidents_path))
    reviews_df = load_reviews(str(reviews_path))
    return answer_with_local_fallback(question, alerts_df, incidents_df, reviews_df)


@st.cache_data(show_spinner=False)
def call_openai_assistant(prompt: str, _api_key: str) -> dict[str, object]:
    """Call OpenAI only after the analyst explicitly clicks Generate."""
    from openai import OpenAI

    client = OpenAI(api_key=_api_key)
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {
                "role": "system",
                "content": (
                    "You are an AI Analyst Assistant for a synthetic SOC lab dashboard. "
                    "You summarize and recommend triage actions only. You do not perform detection logic."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        response_format={"type": "json_object"},
        temperature=0.2,
    )
    content = response.choices[0].message.content or "{}"
    return json.loads(content)
