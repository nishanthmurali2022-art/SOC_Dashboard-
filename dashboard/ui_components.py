"""Reusable Streamlit UI components."""

from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from ai_helpers import safe_text
from config import CHART_CONFIG, SEVERITY_COLORS, SEVERITY_ORDER, SOC_COLORS, UNKNOWN
from data import load_csv_if_exists

def require_columns(df: pd.DataFrame, required_columns: set[str]) -> bool:
    """Show a helpful error if required columns are missing."""
    missing_columns = sorted(required_columns - set(df.columns))
    if not missing_columns:
        return True

    st.error(
        "The alerts file is missing required column(s): "
        f"{', '.join(missing_columns)}. Check that output/alerts.csv uses the expected alert schema."
    )
    return False


def render_chart(fig, height: int | None = None) -> None:
    """Render Plotly charts with a quiet command-center configuration."""
    if height:
        fig.update_layout(height=height)
    st.plotly_chart(fig, width="stretch", config=CHART_CONFIG)


def severity_badge(severity: str) -> str:
    """Return a small HTML badge for a severity label."""
    label = str(severity).title()
    color = SEVERITY_COLORS.get(label, "#9ca3af")
    return f'<span class="badge" style="background:{color};">{html.escape(label)}</span>'


def metric_card(
    label: str,
    value: object,
    note: str = "",
    icon: str = "◆",
    accent: str = "#5794f2",
    spark: int = 72,
) -> None:
    """Render a custom metric card."""
    spark = max(8, min(100, int(spark)))
    st.markdown(
        f"""
        <div class="metric-card" style="--accent: {html.escape(accent)}; --spark: {spark}%;">
            <div class="metric-icon">{html.escape(icon)}</div>
            <div class="metric-label">{html.escape(label)}</div>
            <div class="metric-value">{html.escape(str(value))}</div>
            <div class="metric-note">{html.escape(note)}</div>
            <div class="metric-spark"><span></span></div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def insight_card(label: str, value: object, note: str = "") -> None:
    """Render a compact executive insight card."""
    st.markdown(
        f"""
        <div class="insight-card">
            <div class="insight-label">{html.escape(label)}</div>
            <div class="insight-value">{html.escape(str(value))}</div>
            <div class="insight-note">{html.escape(note)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def incident_card(row: pd.Series, severity_column: str, risk_column: str) -> None:
    """Render one incident as a compact premium card."""
    severity = safe_text(row, severity_column)
    source_ip = safe_text(row, "source_ip")
    title = safe_text(row, "incident_title", safe_text(row, "incident_summary"))
    summary = safe_text(row, "incident_summary", "No summary available.")
    action = safe_text(row, "recommended_action", "Review related alerts and validate evidence.")
    risk = safe_text(row, risk_column, "0")
    badge = severity_badge(severity)
    st.markdown(
        f"""
        <div class="incident-card">
            <div class="incident-id">{html.escape(safe_text(row, "incident_id"))}</div>
            <div class="incident-title">{html.escape(title)}</div>
            <div class="incident-meta">{badge} &nbsp; IP <b>{html.escape(source_ip)}</b> &nbsp; Risk <b>{html.escape(risk)}</b></div>
            <div class="incident-summary">{html.escape(summary)}</div>
            <div class="incident-action">{html.escape(action)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def page_caption(text: str) -> None:
    """Render a compact page description."""
    st.markdown(f'<div class="section-caption">{html.escape(text)}</div>', unsafe_allow_html=True)


def render_panel_start(title: str) -> None:
    """Start a styled panel."""
    st.markdown(f'<div class="panel"><div class="panel-title">{html.escape(title)}</div>', unsafe_allow_html=True)


def render_panel_end() -> None:
    """End a styled panel."""
    st.markdown("</div>", unsafe_allow_html=True)


def html_table(df: pd.DataFrame, columns: list[str], max_rows: int = 50) -> str:
    """Build a compact HTML table with severity badges."""
    visible_df = df[[column for column in columns if column in df.columns]].head(max_rows)
    header = "".join(f"<th>{html.escape(column.replace('_', ' ').title())}</th>" for column in visible_df.columns)
    rows = []

    for _, row in visible_df.iterrows():
        cells = []
        for column in visible_df.columns:
            value = row[column]
            if column == "severity":
                cells.append(f"<td>{severity_badge(value)}</td>")
            else:
                cells.append(f"<td>{html.escape(str(value))}</td>")
        rows.append(f"<tr>{''.join(cells)}</tr>")

    return f'<table class="soc-table"><thead><tr>{header}</tr></thead><tbody>{"".join(rows)}</tbody></table>'


def highest_severity(severities: pd.Series) -> str:
    """Return the highest severity label in a group."""
    normalized = severities.fillna(UNKNOWN).astype(str).str.title()
    return max(normalized, key=lambda severity: SEVERITY_ORDER.get(severity, 0))


def filtered_multiselect(df: pd.DataFrame, column: str, label: str) -> list[str]:
    """Render a multiselect and return selected values."""
    if column not in df.columns:
        return []

    options = sorted(df[column].dropna().astype(str).unique())
    return st.multiselect(label, options, default=options)


def render_header() -> None:
    """Render the dashboard hero header."""
    last_updated = datetime.now().strftime("%b %d, %Y %I:%M %p")
    st.markdown(
        f"""
        <div class="hero">
            <div class="status-badge">Synthetic SOC Lab</div>
            <span class="hero-meta">Demo Data Active · Last refreshed {html.escape(last_updated)}</span>
            <div class="hero-title">SecOps Alert Triage Dashboard</div>
            <div class="hero-subtitle">Multi-source detection, threat analysis, MITRE mapping, and AI-assisted SOC operations</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metric_cards(alerts_df: pd.DataFrame, incidents_path: Path | None = None) -> None:
    """Render executive KPI cards for the command center."""
    total_alerts = len(alerts_df)
    critical_alerts = int((alerts_df["severity"] == "Critical").sum())
    high_alerts = int((alerts_df["severity"] == "High").sum())
    unique_source_ips = int(alerts_df["source_ip"].nunique())
    top_mitre = alerts_df["mitre_id"].mode().iat[0] if not alerts_df.empty else UNKNOWN
    highest_risk = int(alerts_df["risk_score"].max()) if "risk_score" in alerts_df.columns and not alerts_df.empty else 0
    threat_matches = int(alerts_df["threat_intel_match"].sum()) if "threat_intel_match" in alerts_df.columns else 0
    incidents_df = load_csv_if_exists(str(incidents_path)) if incidents_path else None
    total_incidents = 0 if incidents_df is None else len(incidents_df)

    cols = st.columns(8)
    with cols[0]:
        metric_card("Total Alerts", total_alerts, "All sources", "◆", SOC_COLORS["blue"], min(100, total_alerts * 6))
    with cols[1]:
        metric_card("Critical Alerts", critical_alerts, "Immediate review", "●", SOC_COLORS["red"], min(100, critical_alerts * 28))
    with cols[2]:
        metric_card("High Alerts", high_alerts, "Priority queue", "▲", SOC_COLORS["orange"], min(100, high_alerts * 16))
    with cols[3]:
        metric_card("Total Incidents", total_incidents, "Correlated cases", "◈", SOC_COLORS["purple"], min(100, total_incidents * 22))
    with cols[4]:
        metric_card("Unique Source IPs", unique_source_ips, "Distinct origins", "◎", SOC_COLORS["cyan"], min(100, unique_source_ips * 10))
    with cols[5]:
        metric_card("Top MITRE", top_mitre, "Most frequent", "◇", SOC_COLORS["yellow"], 72)
    with cols[6]:
        metric_card("Highest Risk", highest_risk, "Max score", "▣", SOC_COLORS["red"] if highest_risk >= 90 else SOC_COLORS["orange"], highest_risk)
    with cols[7]:
        metric_card("Intel Matches", threat_matches, "Synthetic TI hits", "✦", SOC_COLORS["green"], min(100, threat_matches * 32))
