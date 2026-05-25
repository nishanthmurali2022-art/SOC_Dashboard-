"""Grafana-inspired Streamlit dashboard for multi-source SOC alerts."""

from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from ai_helpers import (
    answer_with_local_fallback,
    answer_with_openai,
    build_ai_prompt,
    format_alert_lines,
    get_most_suspicious_ips,
    load_soc_context,
    local_alert_summary,
    safe_text,
    severity_value,
)
from charts import (
    build_alert_type_ranked_bar,
    build_heatmap,
    build_log_source_treemap,
    build_mitre_sunburst,
    build_risk_gauge,
    build_risk_histogram,
    build_sankey_flow,
    build_severity_donut,
    build_source_ip_risk_scatter,
    chart_title,
    plotly_layout,
    severity_counts_df,
    soc_risk_posture_score,
)
from config import (
    ALERT_SCHEMA_COLUMNS,
    DEFAULT_ALERTS_PATH,
    DEFAULT_ALLOWLIST_PATH,
    DEFAULT_EXECUTIVE_SUMMARY_PATH,
    DEFAULT_INCIDENTS_PATH,
    DEFAULT_REPORT_PATH,
    DEFAULT_REVIEWS_PATH,
    DEFAULT_THREAT_INTEL_PATH,
    DEFAULT_TICKETS_PATH,
    DEFAULT_WEBHOOK_HISTORY_PATH,
    DETECTION_COVERAGE,
    DETECTIONS_DIR,
    ENRICHMENT_FIELDS,
    FALSE_POSITIVE_REASONS,
    PROJECT_ROOT,
    REVIEW_STATUSES,
    SEVERITY_COLORS,
    SEVERITY_ORDER,
    SOC_COLORS,
    UNKNOWN,
)
from data import (
    load_alerts,
    load_csv_if_exists,
    load_report,
    load_reviews,
    load_rule_files,
    save_review,
)
from enrichment import add_ip_enrichment, is_public_ip
from navigation import render_sidebar_navigation
from secrets_manager import get_openai_api_key
from theme import apply_theme
from ui_components import (
    filtered_multiselect,
    highest_severity,
    html_table,
    incident_card,
    insight_card,
    metric_card,
    page_caption,
    render_chart,
    render_header,
    render_metric_cards,
    render_panel_end,
    render_panel_start,
    require_columns,
    severity_badge,
)
from webhooks import render_notifications_webhooks_tab

st.set_page_config(
    page_title="SecOps Alert Triage Dashboard",
    page_icon="🛡️",
    layout="wide",
)


def render_overview_tab(alerts_df: pd.DataFrame) -> None:
    """Show a high-impact executive SOC overview."""
    st.subheader("Command Center Overview")
    page_caption("Executive-grade signal view across alert severity, risk, source behavior, log sources, and MITRE coverage.")

    suspicious_df = get_most_suspicious_ips(alerts_df)
    top_source = suspicious_df.iloc[0]["source_ip"] if not suspicious_df.empty else UNKNOWN
    top_source_score = int(suspicious_df.iloc[0]["suspicion_score"]) if not suspicious_df.empty else 0
    top_alert_type = alerts_df["alert_type"].value_counts().index[0] if "alert_type" in alerts_df.columns and not alerts_df.empty else UNKNOWN
    top_tactic = alerts_df["mitre_tactic"].value_counts().index[0] if "mitre_tactic" in alerts_df.columns and not alerts_df.empty else UNKNOWN
    insight_cols = st.columns(4)
    with insight_cols[0]:
        insight_card("Priority Source", top_source, f"Suspicion score {top_source_score}")
    with insight_cols[1]:
        insight_card("Dominant Detection", top_alert_type, "Most frequent alert type")
    with insight_cols[2]:
        insight_card("Primary ATT&CK Tactic", top_tactic, "Most represented adversary objective")
    with insight_cols[3]:
        insight_card("Posture Readout", f"{soc_risk_posture_score(alerts_df)}/100", "Composite lab risk index")

    top_cols = st.columns([1, 1, 1])
    with top_cols[0]:
        render_chart(build_risk_gauge(alerts_df), 320)
    with top_cols[1]:
        render_chart(build_severity_donut(alerts_df), 320)
    with top_cols[2]:
        render_chart(build_log_source_treemap(alerts_df), 320)

    mid_cols = st.columns([1.15, 0.85])
    with mid_cols[0]:
        render_chart(build_alert_type_ranked_bar(alerts_df, "Alert Type Leaderboard"), 420)
    with mid_cols[1]:
        render_chart(build_source_ip_risk_scatter(alerts_df), 420)

    flow_cols = st.columns([1.05, 0.95])
    with flow_cols[0]:
        render_chart(build_sankey_flow(alerts_df, ["log_source", "alert_type", "severity"], "Detection Flow: Source → Alert → Severity"), 430)
    with flow_cols[1]:
        render_chart(build_heatmap(alerts_df, "alert_type", "mitre_tactic", "Alert Type vs MITRE Tactic Heatmap"), 430)

    lower_cols = st.columns([1, 1])
    with lower_cols[0]:
        render_chart(build_risk_histogram(alerts_df), 360)
    with lower_cols[1]:
        render_chart(build_mitre_sunburst(alerts_df, "MITRE Tactic Overview"), 360)

    render_panel_start("Recent High-Priority Alerts")
    recent_columns = ["alert_id", "log_source", "source_ip", "alert_type", "severity", "risk_score", "mitre_id"]
    st.markdown(html_table(alerts_df.sort_values("risk_score", ascending=False), recent_columns, 8), unsafe_allow_html=True)
    render_panel_end()


def render_alerts_tab(alerts_df: pd.DataFrame) -> None:
    """Show all alerts with filters and severity badges."""
    st.subheader("Alert Queue")
    page_caption("Filter, rank, and inspect normalized alerts with severity badges and risk-focused visual context.")

    render_panel_start("Filter Controls")
    filter_cols = st.columns(5)
    with filter_cols[0]:
        severity_filter = filtered_multiselect(alerts_df, "severity", "Severity")
    with filter_cols[1]:
        alert_type_filter = filtered_multiselect(alerts_df, "alert_type", "Alert type")
    with filter_cols[2]:
        log_source_filter = filtered_multiselect(alerts_df, "log_source", "Log source")
    with filter_cols[3]:
        tactic_filter = filtered_multiselect(alerts_df, "mitre_tactic", "MITRE tactic")
    with filter_cols[4]:
        mitre_filter = filtered_multiselect(alerts_df, "mitre_id", "MITRE ID")
    render_panel_end()

    filtered_df = alerts_df.copy()
    filters = {
        "severity": severity_filter,
        "alert_type": alert_type_filter,
        "log_source": log_source_filter,
        "mitre_tactic": tactic_filter,
        "mitre_id": mitre_filter,
    }

    for column, selected in filters.items():
        if selected:
            filtered_df = filtered_df[filtered_df[column].astype(str).isin(selected)]
        else:
            filtered_df = filtered_df.iloc[0:0]

    chart_cols = st.columns([0.85, 0.85, 1.3])
    with chart_cols[0]:
        render_chart(build_severity_donut(filtered_df, "Filtered Severity"), 300)
    with chart_cols[1]:
        if "log_source" in filtered_df.columns and not filtered_df.empty:
            source_counts = filtered_df["log_source"].value_counts().reset_index()
            source_counts.columns = ["log_source", "count"]
            source_fig = px.bar(source_counts, x="log_source", y="count", color="log_source", title="Filtered Log Sources")
        else:
            source_fig = go.Figure()
        plotly_layout(source_fig)
        render_chart(source_fig, 300)
    with chart_cols[2]:
        if {"risk_score", "alert_type", "severity", "event_count"}.issubset(filtered_df.columns) and not filtered_df.empty:
            bubble_fig = px.scatter(
                filtered_df,
                x="risk_score",
                y="alert_type",
                color="severity",
                size="event_count",
                color_discrete_map=SEVERITY_COLORS,
                hover_data=["alert_id", "source_ip", "mitre_id", "summary"],
                title="Alert Risk Bubble Map",
            )
            plotly_layout(bubble_fig)
            render_chart(bubble_fig, 300)
        else:
            st.info("Risk bubble chart needs risk_score, alert_type, severity, and event_count.")

    suspicious_df = get_most_suspicious_ips(filtered_df)
    if not suspicious_df.empty:
        top_ip_fig = px.bar(
            suspicious_df.head(8).sort_values("suspicion_score"),
            x="suspicion_score",
            y="source_ip",
            orientation="h",
            color="max_risk_score",
            color_continuous_scale=["#243447", SOC_COLORS["orange"], SOC_COLORS["red"]],
            title="Top Suspicious Source IPs",
        )
        plotly_layout(top_ip_fig)
        render_chart(top_ip_fig, 340)

    render_panel_start(f"Filtered Alerts ({len(filtered_df)})")
    alert_columns = [
        "alert_id",
        "first_seen",
        "log_source",
        "source_ip",
        "alert_type",
        "severity",
        "risk_score",
        "mitre_id",
        "summary",
    ]
    st.markdown(html_table(filtered_df, alert_columns, 100), unsafe_allow_html=True)
    render_panel_end()

    st.dataframe(filtered_df, width="stretch", hide_index=True)

    csv_bytes = filtered_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download filtered alerts",
        data=csv_bytes,
        file_name="filtered_alerts.csv",
        mime="text/csv",
    )


def render_attack_types_tab(alerts_df: pd.DataFrame) -> None:
    """Show alert distribution and risk by attack type."""
    st.subheader("Attack Type Analytics")
    page_caption("Rank attack behaviors by alert volume, severity, and risk score.")
    chart_cols = st.columns([1.1, 0.9])

    fig_types = build_alert_type_ranked_bar(alerts_df, "Attack Type Leaderboard")

    severity_counts = (
        alerts_df["severity"]
        .value_counts()
        .reindex(["Critical", "High", "Medium", "Low"], fill_value=0)
        .reset_index()
    )
    severity_counts.columns = ["severity", "count"]
    fig_severity = px.bar(
        severity_counts,
        x="severity",
        y="count",
        color="severity",
        color_discrete_map=SEVERITY_COLORS,
        title="Alerts by Severity",
    )
    plotly_layout(fig_severity)

    with chart_cols[0]:
        render_chart(fig_types, 400)
    with chart_cols[1]:
        render_chart(fig_severity, 400)

    tree_fig = px.treemap(
        alerts_df,
        path=["alert_type", "severity"],
        color="severity",
        color_discrete_map=SEVERITY_COLORS,
        title="Attack Type → Severity Treemap",
    )
    tree_fig.update_traces(marker_line_color="#0b1220", marker_line_width=2)
    plotly_layout(tree_fig)
    render_chart(tree_fig, 430)

    summary_df = (
        alerts_df.groupby("alert_type")
        .agg(
            count=("alert_type", "size"),
            highest_severity=("severity", highest_severity),
            average_risk_score=("risk_score", "mean"),
        )
        .reset_index()
        .sort_values(["count", "average_risk_score"], ascending=False)
    )
    summary_df["average_risk_score"] = summary_df["average_risk_score"].round(1)
    summary_df["max_risk_score"] = (
        alerts_df.groupby("alert_type")["risk_score"]
        .max()
        .reindex(summary_df["alert_type"])
        .reset_index(drop=True)
    )

    radar_df = summary_df.head(8).copy()
    if not radar_df.empty:
        max_count = max(float(radar_df["count"].max()), 1.0)
        radar_df["count_index"] = (radar_df["count"] / max_count * 100).round(1)
        radar_fig = go.Figure()
        radar_fig.add_trace(
            go.Scatterpolar(
                r=radar_df["count_index"],
                theta=radar_df["alert_type"],
                fill="toself",
                name="Alert Count Index",
                line=dict(color=SOC_COLORS["cyan"], width=2),
                fillcolor="rgba(45,212,191,0.18)",
            )
        )
        radar_fig.add_trace(
            go.Scatterpolar(
                r=radar_df["average_risk_score"],
                theta=radar_df["alert_type"],
                fill="toself",
                name="Avg Risk",
                line=dict(color=SOC_COLORS["orange"], width=2),
                fillcolor="rgba(255,152,48,0.14)",
            )
        )
        radar_fig.update_layout(
            title=chart_title("Attack Category Radar", "Compare detection volume against average risk"),
            polar=dict(
                bgcolor="rgba(0,0,0,0)",
                radialaxis=dict(gridcolor="rgba(148,163,184,0.14)", tickfont=dict(size=10)),
                angularaxis=dict(gridcolor="rgba(148,163,184,0.12)", tickfont=dict(size=10)),
            ),
        )
        plotly_layout(radar_fig)
        render_chart(radar_fig, 430)

    top_type = summary_df.iloc[0]["alert_type"] if not summary_df.empty else UNKNOWN
    st.info(
        f"Top alert type: {top_type}. This indicates the most common behavior pattern in the current alert set."
    )

    st.dataframe(summary_df, width="stretch", hide_index=True)


def render_mitre_tab(alerts_df: pd.DataFrame) -> None:
    """Group alerts by MITRE ATT&CK mapping."""
    st.subheader("MITRE ATT&CK Mapping")
    st.write(
        "MITRE ATT&CK maps raw alert behavior to known adversary tactics and techniques. "
        "This helps analysts connect individual events to attacker objectives and common tradecraft."
    )

    mitre_df = (
        alerts_df.groupby(["mitre_tactic", "mitre_technique", "mitre_id"])
        .size()
        .reset_index(name="alert_count")
        .sort_values("alert_count", ascending=False)
    )

    metric_cols = st.columns(3)
    with metric_cols[0]:
        metric_card("MITRE Techniques", alerts_df["mitre_id"].nunique(), "Unique IDs", "◇", SOC_COLORS["yellow"])
    with metric_cols[1]:
        metric_card("MITRE Tactics", alerts_df["mitre_tactic"].nunique(), "Adversary goals", "◎", SOC_COLORS["cyan"])
    with metric_cols[2]:
        metric_card("Mapped Alerts", len(alerts_df), "Current dataset", "◆", SOC_COLORS["blue"])

    top_cols = st.columns([1, 1])
    with top_cols[0]:
        render_chart(build_mitre_sunburst(alerts_df), 430)
    fig_mitre = px.bar(
        mitre_df,
        x="alert_count",
        y="mitre_id",
        color="mitre_tactic",
        orientation="h",
        hover_data=["mitre_technique"],
        title="MITRE Technique Counts",
    )
    plotly_layout(fig_mitre)
    with top_cols[1]:
        render_chart(fig_mitre, 430)

    render_chart(build_heatmap(alerts_df, "mitre_tactic", "severity", "MITRE Tactic vs Severity Heatmap"), 380)

    st.dataframe(mitre_df, width="stretch", hide_index=True)


def render_incidents_tab(incidents_path: Path) -> None:
    """Display correlated incidents built from related alerts."""
    st.subheader("Correlated Incidents")
    page_caption("Higher-level cases grouped from related alerts by source, behavior, and MITRE context.")
    incidents_df = load_csv_if_exists(str(incidents_path))
    if incidents_df is None:
        st.info(f"No incident correlation file found at {incidents_path}. Add output/incidents.csv to view incidents.")
        return

    severity_column = "highest_severity" if "highest_severity" in incidents_df.columns else "severity"
    risk_column = "max_risk_score" if "max_risk_score" in incidents_df.columns else "risk_score"
    incidents_df[severity_column] = incidents_df[severity_column].fillna(UNKNOWN).astype(str).str.title()
    incidents_df[risk_column] = pd.to_numeric(incidents_df[risk_column], errors="coerce").fillna(0)

    metric_cols = st.columns(4)
    with metric_cols[0]:
        metric_card("Total Incidents", len(incidents_df), "Correlated groups")
    with metric_cols[1]:
        metric_card("Critical Incidents", int((incidents_df[severity_column] == "Critical").sum()), "Immediate review")
    with metric_cols[2]:
        metric_card("Unique Sources", incidents_df["source_ip"].nunique(), "Incident origins")
    with metric_cols[3]:
        metric_card("Max Risk Score", int(incidents_df[risk_column].max()), "Highest incident risk")

    top_incidents = incidents_df.sort_values(risk_column, ascending=False).head(3)
    st.markdown("#### Priority Incident Cards")
    card_cols = st.columns(3)
    for index, (_, row) in enumerate(top_incidents.iterrows()):
        with card_cols[index % 3]:
            incident_card(row, severity_column, risk_column)

    chart_cols = st.columns([0.85, 1.15])
    with chart_cols[0]:
        render_chart(build_severity_donut(incidents_df.rename(columns={severity_column: "severity"}), "Incident Severity"), 340)
    with chart_cols[1]:
        incident_fig = px.scatter(
            incidents_df,
            x=risk_column,
            y="source_ip" if "source_ip" in incidents_df.columns else severity_column,
            color=severity_column,
            size=risk_column,
            color_discrete_map=SEVERITY_COLORS,
            hover_data=[column for column in ["incident_id", "alert_types", "mitre_techniques", "incident_summary"] if column in incidents_df.columns],
            title="Incident Risk Landscape",
        )
        plotly_layout(incident_fig)
        render_chart(incident_fig, 340)

    if "incident_summary" in incidents_df.columns:
        summary_counts = incidents_df["incident_summary"].value_counts().head(8).reset_index()
        summary_counts.columns = ["incident_summary", "count"]
        bar_fig = px.bar(summary_counts, x="count", y="incident_summary", orientation="h", title="Incident Summary Themes")
        plotly_layout(bar_fig)
        render_chart(bar_fig, 360)

    render_panel_start("Correlated Incidents")
    columns = [
        "incident_id",
        "source_ip",
        "incident_title",
        "highest_severity",
        "max_risk_score",
        "related_alert_ids",
        "incident_summary",
        "recommended_action",
    ]
    st.markdown(html_table(incidents_df.sort_values(risk_column, ascending=False), columns, 50), unsafe_allow_html=True)
    render_panel_end()

    st.dataframe(incidents_df, width="stretch", hide_index=True)


def render_alert_review_tab(alerts_df: pd.DataFrame, reviews_path: Path) -> None:
    """Allow lightweight CSV-based alert review and notes."""
    reviews_df = load_reviews(str(reviews_path))
    st.write("Review status is stored locally in `output/alert_reviews.csv`; no database is required.")

    alert_id = st.selectbox("Alert ID", alerts_df["alert_id"].tolist())
    selected_alert = alerts_df[alerts_df["alert_id"] == alert_id].iloc[0]
    existing = reviews_df[reviews_df["alert_id"] == alert_id]

    current_status = existing["status"].iloc[0] if not existing.empty else "New"
    current_reason = existing["false_positive_reason"].iloc[0] if not existing.empty else ""
    current_notes = existing["analyst_notes"].iloc[0] if not existing.empty else ""

    render_panel_start("Selected Alert")
    st.markdown(
        html_table(pd.DataFrame([selected_alert]), ["alert_id", "source_ip", "alert_type", "severity", "risk_score", "summary"], 1),
        unsafe_allow_html=True,
    )
    render_panel_end()

    review_cols = st.columns(2)
    with review_cols[0]:
        status = st.selectbox("Review status", REVIEW_STATUSES, index=REVIEW_STATUSES.index(current_status) if current_status in REVIEW_STATUSES else 0)
    with review_cols[1]:
        reason = ""
        if status == "False Positive":
            reason = st.selectbox(
                "False positive reason",
                FALSE_POSITIVE_REASONS,
                index=FALSE_POSITIVE_REASONS.index(current_reason) if current_reason in FALSE_POSITIVE_REASONS else 0,
            )

    notes = st.text_area("Analyst notes", value=current_notes, height=140)

    if st.button("Save review"):
        save_review(reviews_path, alert_id, status, reason, notes)
        st.success("Alert review saved.")

    reviews_df = load_reviews(str(reviews_path))
    st.subheader("Review History")
    st.dataframe(reviews_df, width="stretch", hide_index=True)

    fp_df = reviews_df[reviews_df["status"] == "False Positive"]
    if not fp_df.empty:
        reason_counts = fp_df["false_positive_reason"].replace("", "Unspecified").value_counts().reset_index()
        reason_counts.columns = ["reason", "count"]
        fig = px.bar(reason_counts, x="reason", y="count", title="False Positive Count by Reason")
        plotly_layout(fig)
        render_chart(fig, 320)

    st.info("False positive tracking helps identify noisy rules, expected automation, and allowlist candidates for future tuning.")


def render_coverage_tab() -> None:
    """Show supported detections mapped to MITRE ATT&CK."""
    coverage_df = pd.DataFrame(DETECTION_COVERAGE)
    total_techniques = coverage_df["mitre_id"].nunique()

    metric_cols = st.columns(3)
    with metric_cols[0]:
        metric_card("Supported Detections", len(coverage_df), "Rule concepts")
    with metric_cols[1]:
        metric_card("MITRE Techniques", total_techniques, "Unique technique IDs")
    with metric_cols[2]:
        metric_card("Log Sources", coverage_df["log_source"].nunique(), "SSH, web, process")

    tactic_counts = coverage_df["mitre_tactic"].value_counts().reset_index()
    tactic_counts.columns = ["mitre_tactic", "count"]
    fig = px.bar(tactic_counts, x="mitre_tactic", y="count", title="Detection Coverage by MITRE Tactic")
    plotly_layout(fig)
    render_chart(fig, 360)

    st.dataframe(coverage_df, width="stretch", hide_index=True)


def render_tuning_tab(alerts_df: pd.DataFrame) -> None:
    """Let users adjust common thresholds and see alert-count impact."""
    st.write(
        "Threshold tuning helps analysts understand how noisy or sensitive a detection might be. "
        "These sliders do not rewrite detections; they show a quick what-if view using the sample alert counts."
    )

    slider_cols = st.columns(3)
    with slider_cols[0]:
        ssh_threshold = st.slider("SSH failed-attempt threshold", 1, 20, 5)
    with slider_cols[1]:
        web_404_threshold = st.slider("Web 404 threshold", 1, 25, 12)
    with slider_cols[2]:
        risk_threshold = st.slider("Minimum risk score", 0, 100, 70)

    ssh_candidates = alerts_df[
        (alerts_df["log_source"] == "ssh_auth")
        & (alerts_df["event_count"] >= ssh_threshold)
    ]
    web_candidates = alerts_df[
        (alerts_df["log_source"] == "web_access")
        & (alerts_df["event_count"] >= web_404_threshold)
    ]
    risk_candidates = alerts_df[alerts_df["risk_score"] >= risk_threshold]

    metric_cols = st.columns(3)
    with metric_cols[0]:
        metric_card("SSH Alerts", len(ssh_candidates), f"event_count >= {ssh_threshold}")
    with metric_cols[1]:
        metric_card("Web Alerts", len(web_candidates), f"event_count >= {web_404_threshold}")
    with metric_cols[2]:
        metric_card("Risk Alerts", len(risk_candidates), f"risk_score >= {risk_threshold}")

    tuned_df = pd.concat([ssh_candidates, web_candidates, risk_candidates]).drop_duplicates(subset=["alert_id"])
    st.dataframe(tuned_df.sort_values("risk_score", ascending=False), width="stretch", hide_index=True)


def render_suppressions_tab(alerts_df: pd.DataFrame, allowlist_path: Path) -> None:
    """Show allowlist entries and suppressed alerts."""
    allowlist_df = load_csv_if_exists(str(allowlist_path))
    if "suppressed" in alerts_df.columns:
        suppressed_df = alerts_df[alerts_df["suppressed"] == True]
    else:
        suppressed_df = alerts_df.iloc[0:0]

    metric_cols = st.columns(2)
    with metric_cols[0]:
        metric_card("Suppressed Alerts", len(suppressed_df), "Visible, not deleted")
    with metric_cols[1]:
        metric_card("Allowlist Rules", 0 if allowlist_df is None else len(allowlist_df), "CSV rules")

    st.write("Suppression keeps allowlisted activity visible for transparency while reducing triage priority.")

    if allowlist_df is not None:
        st.subheader("Allowlist")
        st.dataframe(allowlist_df, width="stretch", hide_index=True)

    st.subheader("Suppressed Alerts")
    if suppressed_df.empty:
        st.info("No suppressed alerts found.")
    else:
        reason_counts = suppressed_df["suppression_reason"].replace("", "Unspecified").value_counts().reset_index()
        reason_counts.columns = ["suppression_reason", "count"]
        fig = px.bar(reason_counts, x="suppression_reason", y="count", title="Suppression Reasons")
        plotly_layout(fig)
        render_chart(fig, 320)
        st.dataframe(suppressed_df, width="stretch", hide_index=True)


def render_threat_intel_tab(alerts_df: pd.DataFrame, threat_intel_path: Path) -> None:
    """Show local synthetic threat-intel matches."""
    st.subheader("Threat Intelligence Context")
    page_caption("Synthetic watchlist matches, confidence levels, and related alert context.")
    threat_df = load_csv_if_exists(str(threat_intel_path))
    if "threat_intel_match" in alerts_df.columns:
        matched_df = alerts_df[alerts_df["threat_intel_match"] == True]
    else:
        matched_df = alerts_df.iloc[0:0]

    metric_cols = st.columns(3)
    with metric_cols[0]:
        metric_card("Threat Intel Matches", len(matched_df), "Matched alerts")
    with metric_cols[1]:
        if "threat_intel_confidence" in matched_df.columns:
            high_confidence = int((matched_df["threat_intel_confidence"] == "High").sum())
        else:
            high_confidence = 0
        metric_card("High Confidence", high_confidence, "Priority matches")
    with metric_cols[2]:
        metric_card("Indicators", 0 if threat_df is None else len(threat_df), "Local CSV")

    if not matched_df.empty and "threat_intel_confidence" in matched_df.columns:
        chart_cols = st.columns([0.8, 1.2])
        confidence_counts = matched_df["threat_intel_confidence"].fillna(UNKNOWN).value_counts().reset_index()
        confidence_counts.columns = ["confidence", "count"]
        with chart_cols[0]:
            fig_conf = px.pie(confidence_counts, names="confidence", values="count", hole=0.58, title="Intel Confidence")
            plotly_layout(fig_conf)
            render_chart(fig_conf, 320)
        with chart_cols[1]:
            fig_matches = px.bar(
                matched_df.sort_values("risk_score") if "risk_score" in matched_df.columns else matched_df,
                x="risk_score" if "risk_score" in matched_df.columns else "source_ip",
                y="source_ip" if "source_ip" in matched_df.columns else "alert_type",
                color="severity" if "severity" in matched_df.columns else None,
                color_discrete_map=SEVERITY_COLORS,
                orientation="h",
                title="Threat Intel Matched Alert Risk",
                hover_data=[column for column in ["alert_id", "alert_type", "threat_intel_description"] if column in matched_df.columns],
            )
            plotly_layout(fig_matches)
            render_chart(fig_matches, 320)

    if threat_df is not None:
        st.subheader("Local Threat Intel")
        st.dataframe(threat_df, width="stretch", hide_index=True)

    st.subheader("Matched Alerts")
    st.dataframe(matched_df, width="stretch", hide_index=True)
    st.info("Threat intel matching is local and synthetic. High-confidence matches increase risk score in the sample alert data.")


def render_executive_summary_tab(summary_path: Path, alerts_df: pd.DataFrame) -> None:
    """Render the executive summary report."""
    st.subheader("Executive Summary")
    page_caption("Presentation-ready risk narrative for non-technical stakeholders and leadership updates.")
    report = load_report(str(summary_path))
    if report is None:
        st.info(f"No executive summary found at {summary_path}.")
        return

    chart_cols = st.columns([0.8, 1.2])
    with chart_cols[0]:
        render_chart(build_risk_gauge(alerts_df), 310)
    with chart_cols[1]:
        render_chart(build_alert_type_ranked_bar(alerts_df, "Executive Top Risks by Alert Type"), 310)

    lower_cols = st.columns(2)
    with lower_cols[0]:
        suspicious_df = get_most_suspicious_ips(alerts_df)
        if not suspicious_df.empty:
            top_sources = suspicious_df.head(7).sort_values("suspicion_score")
            fig_sources = px.bar(
                top_sources,
                x="suspicion_score",
                y="source_ip",
                orientation="h",
                color="max_risk_score",
                color_continuous_scale=["#243447", SOC_COLORS["orange"], SOC_COLORS["red"]],
                title="Top Source IP Risk",
            )
            plotly_layout(fig_sources)
            render_chart(fig_sources, 320)
    with lower_cols[1]:
        mitre_counts = alerts_df.groupby(["mitre_id", "mitre_technique"]).size().reset_index(name="count").sort_values("count")
        fig_mitre = px.bar(
            mitre_counts.tail(8),
            x="count",
            y="mitre_id",
            orientation="h",
            hover_data=["mitre_technique"],
            title="Top MITRE Techniques",
        )
        plotly_layout(fig_mitre)
        render_chart(fig_mitre, 320)

    render_panel_start("Executive Summary")
    st.markdown(report)
    render_panel_end()


def render_timeline_tab(alerts_df: pd.DataFrame, incidents_path: Path | None = None) -> None:
    """Show alerts ordered by time with a simple Plotly timeline scatter."""
    st.subheader("Alert Timeline")
    page_caption("Temporal view of alert emergence, severity, source IP, risk score, and MITRE context.")
    time_df = alerts_df.copy()
    time_df["timestamp"] = pd.to_datetime(time_df.get("first_seen"), errors="coerce")
    time_df = time_df.dropna(subset=["timestamp"])

    if time_df.empty:
        st.info("No consistent timestamp data found. Add a parseable first_seen column to enable the timeline.")
        return

    time_df = time_df.sort_values("timestamp")
    fig = px.scatter(
        time_df,
        x="timestamp",
        y="alert_type",
        color="severity",
        size="risk_score",
        color_discrete_map=SEVERITY_COLORS,
        hover_data=["source_ip", "risk_score", "mitre_id", "summary", "log_source"],
        title="Alert Activity Timeline",
    )
    fig.update_traces(marker=dict(line=dict(width=1.2, color="rgba(255,255,255,0.35)"), opacity=0.86))
    incidents_df = load_csv_if_exists(str(incidents_path)) if incidents_path else None
    if incidents_df is not None and not incidents_df.empty:
        incident_time_column = "first_seen" if "first_seen" in incidents_df.columns else None
        if incident_time_column:
            incident_times = pd.to_datetime(incidents_df[incident_time_column], errors="coerce").dropna()
            for incident_time in incident_times.head(12):
                fig.add_vline(
                    x=incident_time,
                    line_width=1,
                    line_dash="dot",
                    line_color="rgba(248,251,255,0.42)",
                )
    plotly_layout(fig)
    render_chart(fig, 520)

    time_df["hour"] = time_df["timestamp"].dt.hour
    heat_df = pd.crosstab(time_df["alert_type"], time_df["hour"])
    heat_fig = px.imshow(
        heat_df,
        text_auto=True,
        aspect="auto",
        color_continuous_scale=["#101a2a", SOC_COLORS["blue"], SOC_COLORS["cyan"]],
        title="Alert Density by Hour",
    )
    plotly_layout(heat_fig)
    render_chart(heat_fig, 360)
    st.dataframe(time_df, width="stretch", hide_index=True)


def render_attack_chain_tab(alerts_df: pd.DataFrame) -> None:
    """Show a simple source-IP view of possible attack progression."""
    st.subheader("Attack Chain View")
    page_caption("Source-IP centered progression across MITRE tactics and alert behaviors.")
    tactic_order = {
        "Reconnaissance": 1,
        "Credential Access": 2,
        "Initial Access": 3,
        "Execution": 4,
        "Command and Control": 5,
        "Defense Evasion": 6,
    }
    chain_df = alerts_df.copy()
    chain_df["timestamp"] = pd.to_datetime(chain_df.get("first_seen"), errors="coerce")
    chain_df["tactic_order"] = chain_df["mitre_tactic"].map(tactic_order).fillna(99)
    chain_df = chain_df.sort_values(["source_ip", "tactic_order", "timestamp"])

    if chain_df.empty:
        st.info("No alert data is available for attack-chain grouping.")
        return

    selected_ip = st.selectbox("Source IP", sorted(chain_df["source_ip"].dropna().astype(str).unique()))
    ip_df = chain_df[chain_df["source_ip"] == selected_ip]

    render_chart(build_sankey_flow(ip_df, ["source_ip", "mitre_tactic", "alert_type"], f"Attack Chain Flow for {selected_ip}"), 420)

    tactic_counts = ip_df.groupby(["mitre_tactic", "severity"]).size().reset_index(name="count")
    if not tactic_counts.empty:
        tactic_fig = px.bar(
            tactic_counts,
            x="mitre_tactic",
            y="count",
            color="severity",
            color_discrete_map=SEVERITY_COLORS,
            title="Tactic Progression by Severity",
        )
        plotly_layout(tactic_fig)
        render_chart(tactic_fig, 320)

    st.write("Possible progression: Reconnaissance -> Credential Access -> Initial Access -> Execution -> Command and Control")
    columns = ["alert_type", "first_seen", "severity", "mitre_tactic", "mitre_id", "summary"]
    st.markdown(html_table(ip_df, columns, 50), unsafe_allow_html=True)


def render_ai_assistant_tab(
    alerts_df: pd.DataFrame,
    incidents_path: Path,
    executive_summary_path: Path,
) -> None:
    """Optional AI layer for explanations, not detection."""
    st.subheader("AI Analyst Assistant")
    st.info(
        "AI output is analyst assistance only. Rule-based alerts remain the source of truth; "
        "the assistant summarizes, explains, and recommends review actions."
    )

    api_key = get_openai_api_key()
    enable_ai = st.checkbox("Enable AI assistance")

    if enable_ai and not api_key:
        st.warning(
            "OPENAI_API_KEY was not found in Streamlit secrets. Add it to `.streamlit/secrets.toml` "
            "to enable API-backed summaries. Local template mode is still available."
        )

    selected_alert_id = st.selectbox("Alert ID", alerts_df["alert_id"].tolist(), key="ai_alert_id")
    selected_alert = alerts_df[alerts_df["alert_id"] == selected_alert_id].iloc[0].fillna("").to_dict()
    incidents_df = load_csv_if_exists(str(incidents_path))
    incidents = [] if incidents_df is None else incidents_df.fillna("").to_dict(orient="records")

    daily_context = {
        "total_alerts": int(len(alerts_df)),
        "critical_alerts": int((alerts_df["severity"] == "Critical").sum()),
        "high_alerts": int((alerts_df["severity"] == "High").sum()),
        "top_alert_types": alerts_df["alert_type"].value_counts().head(5).to_dict(),
        "top_mitre_ids": alerts_df["mitre_id"].value_counts().head(5).to_dict(),
        "executive_summary_exists": executive_summary_path.exists(),
    }

    render_panel_start("Selected Alert Context")
    st.markdown(
        html_table(
            pd.DataFrame([selected_alert]),
            ["alert_id", "source_ip", "alert_type", "severity", "risk_score", "mitre_id", "summary"],
            1,
        ),
        unsafe_allow_html=True,
    )
    render_panel_end()

    if st.button("Generate AI Summary"):
        prompt = build_ai_prompt(selected_alert, incidents, daily_context)
        result: dict[str, object]

        if enable_ai and api_key:
            try:
                result = call_openai_assistant(prompt, api_key)
            except Exception as exc:
                st.error(f"OpenAI API call failed: {exc}")
                st.info("Showing local template-based summary instead.")
                result = local_alert_summary(selected_alert)
        else:
            result = local_alert_summary(selected_alert)

        render_panel_start("AI Analyst Assistance")
        st.markdown("**Summary**")
        st.write(result.get("summary", "insufficient evidence"))
        st.markdown("**Risk Explanation**")
        st.write(result.get("risk_explanation", "insufficient evidence"))
        st.markdown("**Recommended Analyst Actions**")
        st.write(result.get("recommended_actions", []))
        st.markdown("**False Positive Considerations**")
        st.write(result.get("false_positive_considerations", []))
        st.markdown("**Analyst Priority**")
        st.write(result.get("analyst_priority", UNKNOWN))

        if result.get("incident_summary"):
            st.markdown("**Top Incident Summary**")
            st.write(result.get("incident_summary"))
        if result.get("executive_daily_summary"):
            st.markdown("**Executive-Style Daily SOC Summary**")
            st.write(result.get("executive_daily_summary"))
        render_panel_end()
    else:
        st.caption("Click Generate AI Summary to run local template mode or an optional OpenAI API call.")


def render_ai_chatbot_tab(
    alerts_df: pd.DataFrame,
    incidents_path: Path,
    report_path: Path,
    executive_summary_path: Path,
    reviews_path: Path,
) -> None:
    """Chatbot for asking questions about local SOC data."""
    st.subheader("AI SOC Chatbot")
    st.info("AI output is advisory and should be validated by an analyst.")

    if alerts_df.empty:
        st.error("Alert data is missing or empty. Restore `output/alerts.csv` to use the chatbot.")
        return

    api_key = get_openai_api_key()
    enable_ai = st.checkbox("Enable OpenAI-backed chat responses", value=bool(api_key))
    mode_label = "OpenAI mode" if enable_ai and api_key else "Local fallback mode"
    st.caption(f"Current chatbot mode: **{mode_label}**")
    if enable_ai and not api_key:
        st.warning("OPENAI_API_KEY was not found in Streamlit secrets. The chatbot will use smart local fallback mode.")

    example_questions = [
        "Which IP is most suspicious?",
        "List brute force IPs",
        "Show critical alerts",
        "What should I investigate first?",
        "Explain MITRE ATT&CK",
        "What is SOC?",
    ]
    example_cols = st.columns(3)
    selected_example = None
    for index, example in enumerate(example_questions):
        with example_cols[index % 3]:
            if st.button(example, key=f"soc_chat_example_{index}"):
                selected_example = example

    if "soc_chat_history" not in st.session_state:
        st.session_state.soc_chat_history = [
            {
                "role": "assistant",
                "content": (
                    "Ask me about suspicious IPs, brute-force alerts, critical alerts, MITRE techniques, "
                    "false positives, SOC concepts, or what to investigate first."
                ),
            }
        ]

    if st.button("Clear chat history"):
        st.session_state.soc_chat_history = []

    for message in st.session_state.soc_chat_history:
        with st.chat_message(message["role"]):
            st.markdown(message["content"])

    question = selected_example or st.chat_input("Ask a SOC triage question")
    if not question:
        return

    st.session_state.soc_chat_history.append({"role": "user", "content": question})
    with st.chat_message("user"):
        st.markdown(question)

    context = load_soc_context(
        alerts_df,
        incidents_path,
        report_path,
        executive_summary_path,
        reviews_path,
    )
    incidents_df = load_csv_if_exists(str(incidents_path))
    reviews_df = load_reviews(str(reviews_path))

    if enable_ai and api_key:
        try:
            answer = answer_with_openai(question, context)
        except Exception as exc:
            st.error(f"OpenAI API call failed: {exc}")
            answer = answer_with_local_fallback(question, alerts_df, incidents_df, reviews_df)
    else:
        answer = answer_with_local_fallback(question, alerts_df, incidents_df, reviews_df)

    st.session_state.soc_chat_history.append({"role": "assistant", "content": answer})
    with st.chat_message("assistant"):
        st.markdown(answer)


def render_gap_analysis_tab() -> None:
    """Explain log field coverage and recommended improvements."""
    gap_rows = [
        {
            "log_source": "ssh_auth",
            "available_fields": "timestamp, host, user, source_ip, source_port, result",
            "missing_fields": "geo, asset_owner, auth_method detail, MFA result",
            "recommended_improvements": "Add asset inventory context, MFA logs, and normalized authentication outcome fields.",
        },
        {
            "log_source": "web_access",
            "available_fields": "source_ip, timestamp, method, path, status_code, response_size, user_agent",
            "missing_fields": "request_id, host header, username, session_id, WAF action",
            "recommended_improvements": "Capture request IDs, virtual host names, authenticated user context, and WAF decision fields.",
        },
        {
            "log_source": "process_security",
            "available_fields": "timestamp, host, user, process_name, command_line, source_ip",
            "missing_fields": "parent_process, process_hash, integrity level, endpoint ID",
            "recommended_improvements": "Add parent-child process lineage, hashes, endpoint identifiers, and EDR severity/context.",
        },
    ]
    gap_df = pd.DataFrame(gap_rows)
    st.write(
        "Gap analysis helps determine whether detections have enough context for triage. "
        "Better fields usually mean fewer false positives and faster investigations."
    )
    st.dataframe(gap_df, width="stretch", hide_index=True)


def render_rules_tab() -> None:
    """Browse Sigma-style YAML rules."""
    rules = load_rule_files(str(DETECTIONS_DIR))
    if not rules:
        st.info(f"No Sigma-style rules found in {DETECTIONS_DIR}.")
        return

    selected_rule = st.selectbox("Detection rule", list(rules))
    st.code(rules[selected_rule], language="yaml")


def render_enrichment_tab(alerts_df: pd.DataFrame) -> None:
    """Enrich public source IPs and display the enrichment result."""
    st.subheader("IP Enrichment")
    page_caption("Optional IPinfo context for public source IPs. Internal/private addresses are never sent for enrichment.")
    enable_enrichment = st.checkbox("Enable IP enrichment using IPinfo")
    enriched_df = add_ip_enrichment(alerts_df, enable_enrichment)

    enriched_df["ip_scope"] = enriched_df["source_ip"].astype(str).map(lambda ip: "Public" if is_public_ip(ip) else "Private/Reserved")
    scope_counts = enriched_df["ip_scope"].value_counts().reset_index()
    scope_counts.columns = ["ip_scope", "count"]

    chart_cols = st.columns([0.7, 1.3])
    with chart_cols[0]:
        scope_fig = px.pie(scope_counts, names="ip_scope", values="count", hole=0.58, title="Public vs Private/Reserved IPs")
        plotly_layout(scope_fig)
        render_chart(scope_fig, 320)
    with chart_cols[1]:
        if enable_enrichment and "country" in enriched_df.columns:
            country_counts = (
                enriched_df[enriched_df["country"] != UNKNOWN]["country"]
                .value_counts()
                .head(10)
                .reset_index()
            )
            country_counts.columns = ["country", "count"]
            if not country_counts.empty:
                country_fig = px.bar(country_counts, x="count", y="country", orientation="h", title="Enriched Country Distribution")
                plotly_layout(country_fig)
                render_chart(country_fig, 320)
            else:
                st.info("No country data is available yet. Enable enrichment and use public routable IPs for richer context.")
        else:
            org_counts = enriched_df["source_ip"].value_counts().head(10).reset_index()
            org_counts.columns = ["source_ip", "count"]
            source_fig = px.bar(org_counts, x="count", y="source_ip", orientation="h", title="Source IP Distribution")
            plotly_layout(source_fig)
            render_chart(source_fig, 320)

    if enable_enrichment:
        enrichment_cols = st.columns([1, 1])
        with enrichment_cols[0]:
            if "org" in enriched_df.columns:
                org_counts = (
                    enriched_df[enriched_df["org"] != UNKNOWN]["org"]
                    .value_counts()
                    .head(8)
                    .reset_index()
                )
                org_counts.columns = ["org", "count"]
                if not org_counts.empty:
                    org_fig = px.bar(
                        org_counts.sort_values("count"),
                        x="count",
                        y="org",
                        orientation="h",
                        title=chart_title("Enriched Organization Distribution", "Provider/ASN context from IPinfo when available"),
                    )
                    plotly_layout(org_fig)
                    render_chart(org_fig, 340)
                else:
                    st.info("Organization enrichment is unavailable for the current IP set.")
        with enrichment_cols[1]:
            if "loc" in enriched_df.columns:
                loc_df = enriched_df[enriched_df["loc"].astype(str).str.contains(",", na=False)].copy()
                if not loc_df.empty:
                    loc_df[["lat", "lon"]] = loc_df["loc"].str.split(",", expand=True, n=1)
                    loc_df["lat"] = pd.to_numeric(loc_df["lat"], errors="coerce")
                    loc_df["lon"] = pd.to_numeric(loc_df["lon"], errors="coerce")
                    loc_df = loc_df.dropna(subset=["lat", "lon"])
                if not loc_df.empty:
                    map_fig = px.scatter_geo(
                        loc_df,
                        lat="lat",
                        lon="lon",
                        color="severity" if "severity" in loc_df.columns else None,
                        size="risk_score" if "risk_score" in loc_df.columns else None,
                        color_discrete_map=SEVERITY_COLORS,
                        hover_data=[column for column in ["source_ip", "city", "region", "country", "org"] if column in loc_df.columns],
                        title=chart_title("Approximate IP Geolocation", "Approximate enrichment context, not physical-location evidence"),
                    )
                    map_fig.update_geos(
                        bgcolor="rgba(0,0,0,0)",
                        showland=True,
                        landcolor="rgba(30,41,59,0.72)",
                        showocean=True,
                        oceancolor="rgba(8,13,22,0.92)",
                        showcountries=True,
                        countrycolor="rgba(148,163,184,0.22)",
                    )
                    plotly_layout(map_fig)
                    render_chart(map_fig, 340)
                else:
                    st.info("Map view appears after IPinfo returns valid latitude/longitude values.")

    display_columns = [
        "source_ip",
        "alert_type",
        "severity",
        "log_source",
        *ENRICHMENT_FIELDS,
    ]
    display_columns = [column for column in display_columns if column in enriched_df.columns]

    render_panel_start("Enriched Source IPs")
    st.dataframe(enriched_df[display_columns], width="stretch", hide_index=True)
    render_panel_end()

    csv_bytes = enriched_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download enriched data",
        data=csv_bytes,
        file_name="alerts_enriched.csv",
        mime="text/csv",
    )

    st.info("Private/internal IPs are skipped and are not sent to IPinfo. Unknown is shown when enrichment is disabled or unavailable.")


def render_report_tab(report_path: Path) -> None:
    """Render the analyst report if one has been generated."""
    report = load_report(str(report_path))
    if report is None:
        st.info(f"No analyst report found yet at {report_path}. Generate or add output/incident_report.md to view it here.")
        return

    render_panel_start("Analyst Report")
    st.markdown(report)
    render_panel_end()


def empty_alerts_frame() -> pd.DataFrame:
    """Return an empty alert frame with the expected dashboard schema."""
    return pd.DataFrame(columns=ALERT_SCHEMA_COLUMNS)


def landing_metrics(alerts_df: pd.DataFrame, incidents_path: Path) -> dict[str, int | str]:
    """Build homepage metrics with graceful fallbacks."""
    incidents_df = load_csv_if_exists(str(incidents_path))
    return {
        "total_alerts": int(len(alerts_df)),
        "critical_alerts": int((alerts_df["severity"] == "Critical").sum()) if "severity" in alerts_df.columns else 0,
        "high_alerts": int((alerts_df["severity"] == "High").sum()) if "severity" in alerts_df.columns else 0,
        "total_incidents": 0 if incidents_df is None else int(len(incidents_df)),
        "mitre_techniques": int(alerts_df["mitre_id"].nunique()) if "mitre_id" in alerts_df.columns else 0,
        "unique_source_ips": int(alerts_df["source_ip"].nunique()) if "source_ip" in alerts_df.columns else 0,
        "threat_intel_matches": int(alerts_df["threat_intel_match"].sum()) if "threat_intel_match" in alerts_df.columns else 0,
        "suppressed_alerts": int(alerts_df["suppressed"].sum()) if "suppressed" in alerts_df.columns else 0,
    }


def render_workflow_section() -> None:
    """Render the SOC workflow as connected panels."""
    steps = [
        ("01", "Log Ingestion", "Synthetic SSH, web, and process/security telemetry."),
        ("02", "Detection Logic", "Rule-based analytics generate normalized alerts."),
        ("03", "Alert Triage", "Risk, severity, evidence, and analyst review context."),
        ("04", "MITRE Mapping", "Behavior mapped to ATT&CK tactics and techniques."),
        ("05", "Threat Intel Enrichment", "Local indicators and optional IPinfo context."),
        ("06", "Incident Correlation", "Related alerts grouped into higher-level cases."),
        ("07", "Analyst Review", "Status, notes, false positives, and suppression visibility."),
        ("08", "ServiceNow Response", "Ticket-ready workflow for escalation simulation."),
    ]
    for row_start in range(0, len(steps), 4):
        cols = st.columns(4)
        for col, (index, title, note) in zip(cols, steps[row_start:row_start + 4]):
            with col:
                st.markdown(
                    (
                        '<div class="workflow-step">'
                        f'<div class="workflow-index">{html.escape(index)}</div>'
                        f'<div class="workflow-title">{html.escape(title)}</div>'
                        f'<div class="workflow-note">{html.escape(note)}</div>'
                        "</div>"
                    ),
                    unsafe_allow_html=True,
                )


def render_detection_coverage_cards() -> None:
    """Render detection coverage domains as premium cards."""
    domains = {
        "Authentication Security": [
            "SSH Brute Force",
            "Successful Login After Failures",
            "Privileged User Targeting",
            "Multiple Username Targeting",
        ],
        "Web Reconnaissance": [
            "Web Recon Scanning",
            "Sensitive Path Probing",
        ],
        "Endpoint / Process Activity": [
            "Suspicious Command Execution",
            "Reverse Shell Indicator",
            "Base64 Decode Activity",
        ],
        "Threat Intelligence": [
            "Local threat intel matching",
            "IP enrichment",
            "Suppression / allowlist logic",
        ],
        "MITRE ATT&CK Mapping": [
            "Credential Access",
            "Reconnaissance",
            "Execution",
            "Defense Evasion",
        ],
        "Incident Response": [
            "Alert review",
            "Incident grouping",
            "ServiceNow ticket creation",
            "Executive summary reporting",
        ],
    }
    cards = st.columns(3)
    for index, (domain, detections) in enumerate(domains.items()):
        with cards[index % 3]:
            st.markdown(
                f"""
                <div class="landing-card">
                    <div class="landing-card-title">{html.escape(domain)}</div>
                    <div class="landing-card-body">{html.escape(" · ".join(detections))}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def render_mitre_coverage_snapshot() -> None:
    """Render a static MITRE coverage snapshot for the landing page."""
    rows = [
        {"mitre_id": "T1110", "tactic": "Credential Access", "technique": "Brute Force", "detection": "SSH Brute Force"},
        {"mitre_id": "T1078", "tactic": "Initial Access", "technique": "Valid Accounts", "detection": "Successful Login After Failures"},
        {"mitre_id": "T1087", "tactic": "Discovery", "technique": "Account Discovery", "detection": "Multiple Username Targeting"},
        {"mitre_id": "T1595", "tactic": "Reconnaissance", "technique": "Active Scanning", "detection": "Web Recon Scanning"},
        {"mitre_id": "T1083", "tactic": "Discovery", "technique": "File and Directory Discovery", "detection": "Sensitive Path Probing"},
        {"mitre_id": "T1059", "tactic": "Execution", "technique": "Command and Scripting Interpreter", "detection": "Suspicious Command Execution"},
        {"mitre_id": "T1140", "tactic": "Defense Evasion", "technique": "Deobfuscate/Decode Files or Information", "detection": "Base64 Decode Activity"},
    ]
    st.markdown(html_table(pd.DataFrame(rows), ["mitre_id", "tactic", "technique", "detection"], 20), unsafe_allow_html=True)


def render_capability_cards() -> None:
    """Render concise project capability cards."""
    capabilities = [
        "Multi-source log ingestion",
        "Rule-based detection logic",
        "Risk scoring",
        "MITRE ATT&CK mapping",
        "Alert correlation",
        "Case management",
        "IP enrichment",
        "Threat intelligence matching",
        "AI analyst assistant",
        "ServiceNow ticketing simulation",
        "Executive reporting",
    ]
    cols = st.columns(4)
    for index, capability in enumerate(capabilities):
        with cols[index % 4]:
            st.markdown(
                f"""
                <div class="landing-card">
                    <div class="landing-card-title">{html.escape(capability)}</div>
                    <div class="landing-card-body">Portfolio-ready SOC workflow capability using synthetic lab data.</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def render_soc_landing_page(alerts_df: pd.DataFrame, incidents_path: Path) -> None:
    """Render the premium SOC landing/cover page."""
    metrics = landing_metrics(alerts_df, incidents_path)
    st.markdown(
        """
        <div class="soc-cover">
            <div class="soc-cover-content">
                <span class="cover-badge">Synthetic SOC Lab</span>
                <span class="cover-badge">Multi-Source Detection</span>
                <span class="cover-badge">MITRE ATT&CK Mapped</span>
                <span class="cover-badge">AI-Assisted Triage</span>
                <span class="cover-badge">ServiceNow-Ready Workflow</span>
                <div class="soc-cover-title">Security Operations Center</div>
                <div class="soc-cover-subtitle">
                    AI-Assisted SecOps Alert Triage, Threat Detection, MITRE Mapping, and Incident Response Simulation
                </div>
                <div class="landing-card-body">
                    This project simulates a modern SOC workflow by ingesting synthetic logs, applying detection logic,
                    correlating alerts into incidents, enriching indicators, mapping activity to MITRE ATT&CK, and
                    supporting analyst review and response workflows.
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    metric_cols = st.columns(8)
    metric_specs = [
        ("Total Alerts", metrics["total_alerts"], "Normalized detections", "◆", SOC_COLORS["blue"]),
        ("Critical Alerts", metrics["critical_alerts"], "Immediate review", "●", SOC_COLORS["red"]),
        ("High Alerts", metrics["high_alerts"], "Priority queue", "▲", SOC_COLORS["orange"]),
        ("Total Incidents", metrics["total_incidents"], "Correlated cases", "◈", SOC_COLORS["purple"]),
        ("MITRE Techniques", metrics["mitre_techniques"], "Covered IDs", "◇", SOC_COLORS["yellow"]),
        ("Unique Source IPs", metrics["unique_source_ips"], "Observed origins", "◎", SOC_COLORS["cyan"]),
        ("Intel Matches", metrics["threat_intel_matches"], "Synthetic TI hits", "✦", SOC_COLORS["green"]),
        ("Suppressed Alerts", metrics["suppressed_alerts"], "Transparent allowlist", "⊘", SOC_COLORS["muted"]),
    ]
    for index, (label, value, note, icon, accent) in enumerate(metric_specs):
        with metric_cols[index]:
            metric_card(label, value, note, icon, accent, min(100, int(value) * 18 if isinstance(value, int) else 70))

    st.subheader("SOC Workflow")
    page_caption("From raw synthetic telemetry to alert triage, incident grouping, and response-ready escalation.")
    render_workflow_section()

    st.subheader("Detection Coverage")
    page_caption("Coverage domains represented in this synthetic SOC lab.")
    render_detection_coverage_cards()

    st.subheader("MITRE ATT&CK Coverage Snapshot")
    page_caption("Representative tactic and technique mapping used to explain alert behavior.")
    render_mitre_coverage_snapshot()

    st.subheader("Project Capabilities")
    render_capability_cards()

    render_panel_start("Enter SOC Dashboard")
    st.write(
        "Use the sidebar to open Overview, Alerts, Incidents, MITRE Mapping, AI SOC Chatbot, or ServiceNow Tickets. "
        "The dashboard uses synthetic data only and is designed for learning, portfolio demonstration, and internship preparation."
    )
    if st.button("Open Overview"):
        st.session_state.active_page = "Overview"
        st.rerun()
    render_panel_end()

    st.warning(
        "Synthetic SOC lab only: this project does not use real company data, real credentials, or production systems. "
        "Do not test systems without explicit permission."
    )


def render_servicenow_tickets_tab(alerts_df: pd.DataFrame, tickets_path: Path) -> None:
    """Simulate a ServiceNow-ready ticket queue from high-priority alerts."""
    st.subheader("ServiceNow Tickets")
    page_caption("Ticket-ready response workflow simulation for escalation and analyst handoff.")
    ticket_df = load_csv_if_exists(str(tickets_path))
    if ticket_df is None:
        high_priority = alerts_df[alerts_df["severity"].isin(["Critical", "High"])].copy() if "severity" in alerts_df.columns else alerts_df.head(0).copy()
        ticket_df = pd.DataFrame([
            {
                "ticket_id": f"SNOW-{index + 1:04d}",
                "alert_id": row.get("alert_id", UNKNOWN),
                "short_description": row.get("alert_type", "Security alert requires review"),
                "source_ip": row.get("source_ip", UNKNOWN),
                "priority": "P1" if row.get("severity") == "Critical" else "P2",
                "state": "Ready for Review",
                "assignment_group": "Security Operations",
                "recommended_action": "Validate evidence, review related alerts, and escalate if unauthorized.",
            }
            for index, (_, row) in enumerate(high_priority.head(12).iterrows())
        ])

    metric_cols = st.columns(4)
    with metric_cols[0]:
        metric_card("Ticket Candidates", len(ticket_df), "Critical/High alerts", "▤", SOC_COLORS["blue"])
    with metric_cols[1]:
        p1_count = int((ticket_df["priority"] == "P1").sum()) if "priority" in ticket_df.columns else 0
        metric_card("P1 Tickets", p1_count, "Critical severity", "●", SOC_COLORS["red"])
    with metric_cols[2]:
        p2_count = int((ticket_df["priority"] == "P2").sum()) if "priority" in ticket_df.columns else 0
        metric_card("P2 Tickets", p2_count, "High severity", "▲", SOC_COLORS["orange"])
    with metric_cols[3]:
        metric_card("Workflow Mode", "Sim", "No external API calls", "◇", SOC_COLORS["cyan"])

    render_panel_start("ServiceNow-Ready Ticket Queue")
    if ticket_df.empty:
        st.info("No ticket candidates found. Critical and High alerts will appear here as ServiceNow-ready records.")
    else:
        st.dataframe(ticket_df, width="stretch", hide_index=True)
        st.download_button(
            "Download simulated tickets",
            data=ticket_df.to_csv(index=False).encode("utf-8"),
            file_name="servicenow_ticket_simulation.csv",
            mime="text/csv",
        )
    render_panel_end()
























def main() -> None:
    apply_theme()
    render_header()

    with st.sidebar:
        active_page = render_sidebar_navigation()
        st.divider()
        st.markdown('<div class="nav-section">Data Sources</div>', unsafe_allow_html=True)
        with st.expander("Local project files", expanded=False):
            alerts_path = st.text_input("Alerts CSV", str(DEFAULT_ALERTS_PATH))
            incidents_path = st.text_input("Incidents CSV", str(DEFAULT_INCIDENTS_PATH))
            report_path = st.text_input("Analyst report", str(DEFAULT_REPORT_PATH))
            executive_summary_path = st.text_input("Executive summary", str(DEFAULT_EXECUTIVE_SUMMARY_PATH))
            st.caption("Default source: output/alerts.csv")

    alerts_file = Path(alerts_path).expanduser()
    if not alerts_file.exists():
        if active_page == "Security Operations Center":
            alerts_df = empty_alerts_frame()
            st.info(f"Alert file not found at {alerts_file}. Landing metrics are shown as 0 until output/alerts.csv is generated.")
            render_soc_landing_page(alerts_df, Path(incidents_path).expanduser())
            return
        st.error(
            f"Could not find alerts CSV file: {alerts_file}. "
            "Create output/alerts.csv or restore the sample alert dataset before launching the dashboard."
        )
        st.stop()

    alerts_df = load_alerts(str(alerts_file))
    required_columns = {
        "alert_id",
        "log_source",
        "source_ip",
        "alert_type",
        "severity",
            "risk_score",
            "event_count",
            "mitre_tactic",
            "mitre_technique",
            "mitre_id",
    }
    if not require_columns(alerts_df, required_columns):
        st.stop()

    if active_page != "Security Operations Center":
        render_metric_cards(alerts_df, Path(incidents_path).expanduser())

    if active_page == "Security Operations Center":
        render_soc_landing_page(alerts_df, Path(incidents_path).expanduser())
    elif active_page == "Overview":
        render_overview_tab(alerts_df)
    elif active_page == "Alerts":
        render_alerts_tab(alerts_df)
    elif active_page == "Incidents":
        render_incidents_tab(Path(incidents_path).expanduser())
    elif active_page == "Timeline":
        render_timeline_tab(alerts_df, Path(incidents_path).expanduser())
    elif active_page == "Attack Chain":
        render_attack_chain_tab(alerts_df)
    elif active_page == "Attack Types":
        render_attack_types_tab(alerts_df)
    elif active_page == "MITRE Mapping":
        render_mitre_tab(alerts_df)
    elif active_page == "Detection Coverage":
        render_coverage_tab()
    elif active_page == "Detection Tuning":
        render_tuning_tab(alerts_df)
    elif active_page == "Detection Rules":
        render_rules_tab()
    elif active_page == "Log Ingestion Gaps":
        render_gap_analysis_tab()
    elif active_page == "Threat Intel":
        render_threat_intel_tab(alerts_df, DEFAULT_THREAT_INTEL_PATH)
    elif active_page == "IP Enrichment":
        render_enrichment_tab(alerts_df)
    elif active_page == "Suppressions":
        render_suppressions_tab(alerts_df, DEFAULT_ALLOWLIST_PATH)
    elif active_page == "Alert Review":
        render_alert_review_tab(alerts_df, DEFAULT_REVIEWS_PATH)
    elif active_page == "AI Analyst Assistant":
        render_ai_assistant_tab(
            alerts_df,
            Path(incidents_path).expanduser(),
            Path(executive_summary_path).expanduser(),
        )
    elif active_page == "AI SOC Chatbot":
        render_ai_chatbot_tab(
            alerts_df,
            Path(incidents_path).expanduser(),
            Path(report_path).expanduser(),
            Path(executive_summary_path).expanduser(),
            DEFAULT_REVIEWS_PATH,
        )
    elif active_page == "Executive Summary":
        render_executive_summary_tab(Path(executive_summary_path).expanduser(), alerts_df)
    elif active_page == "Analyst Report":
        render_report_tab(Path(report_path).expanduser())
    elif active_page == "ServiceNow Tickets":
        render_servicenow_tickets_tab(alerts_df, DEFAULT_TICKETS_PATH)
    elif active_page == "Notifications & Webhooks":
        render_notifications_webhooks_tab(alerts_df, Path(incidents_path).expanduser(), DEFAULT_WEBHOOK_HISTORY_PATH)


if __name__ == "__main__":
    main()
