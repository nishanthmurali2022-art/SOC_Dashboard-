"""Sidebar navigation for the SOC dashboard."""

from __future__ import annotations

import html

import streamlit as st

def render_sidebar_navigation() -> str:
    """Render grouped sidebar navigation and return the selected page label."""
    nav_version = "soc_home_default_v2"
    if st.session_state.get("nav_version") != nav_version:
        st.session_state.active_page = "Security Operations Center"
        st.session_state.nav_version = nav_version

    nav_groups = {
        "Platform": [
            "Security Operations Center",
        ],
        "Command Center": [
            "Overview",
            "Alerts",
            "Incidents",
            "Timeline",
            "Attack Chain",
        ],
        "Detection & Analytics": [
            "Attack Types",
            "MITRE Mapping",
            "Detection Coverage",
            "Detection Tuning",
            "Detection Rules",
            "Log Ingestion Gaps",
        ],
        "Threat & Context": [
            "Threat Intel",
            "IP Enrichment",
            "Suppressions",
            "Alert Review",
        ],
        "AI & Reporting": [
            "AI Analyst Assistant",
            "AI SOC Chatbot",
            "Executive Summary",
            "Analyst Report",
        ],
        "Integrations": [
            "ServiceNow Tickets",
            "Notifications & Webhooks",
        ],
    }
    icons = {
        "Security Operations Center": "▦",
        "Overview": "▣",
        "Alerts": "◆",
        "Incidents": "◈",
        "Timeline": "⏱",
        "Attack Chain": "⇄",
        "Attack Types": "▲",
        "MITRE Mapping": "◇",
        "Detection Coverage": "◎",
        "Detection Tuning": "◐",
        "Detection Rules": "▤",
        "Log Ingestion Gaps": "□",
        "Threat Intel": "✦",
        "IP Enrichment": "◎",
        "Suppressions": "⊘",
        "Alert Review": "✓",
        "AI Analyst Assistant": "✧",
        "AI SOC Chatbot": "◌",
        "Executive Summary": "▰",
        "Analyst Report": "▥",
        "ServiceNow Tickets": "▧",
        "Notifications & Webhooks": "◍",
    }

    st.markdown(
        """
        <div class="sidebar-brand">
            <div class="sidebar-brand-title">SOC Command Center</div>
            <div class="sidebar-brand-subtitle">Synthetic lab telemetry · local triage workspace</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    current_page = st.session_state.get("active_page", "Security Operations Center")
    for section, pages in nav_groups.items():
        st.markdown(f'<div class="nav-section">{html.escape(section)}</div>', unsafe_allow_html=True)
        labels = [f"{icons[page]}  {page}" for page in pages]
        current_index = pages.index(current_page) if current_page in pages else None
        selected = st.radio(
            section,
            labels,
            index=current_index if current_index is not None else 0,
            label_visibility="collapsed",
            key=f"nav_{section}",
        )
        selected_page = selected.split("  ", 1)[1]
        if selected_page != pages[0] or current_index is not None:
            st.session_state.active_page = selected_page
            current_page = selected_page

    return current_page
