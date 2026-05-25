"""Dashboard theme and CSS."""

from __future__ import annotations

import streamlit as st

def apply_theme() -> None:
    """Add a polished dark SOC command-center theme."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
        html, body, [class*="css"] {
            font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        }
        .stApp {
            background:
                radial-gradient(circle at 18% 0%, rgba(87, 148, 242, 0.16), transparent 28rem),
                radial-gradient(circle at 86% 12%, rgba(45, 212, 191, 0.10), transparent 26rem),
                linear-gradient(180deg, #070b12 0%, #0a0f18 42%, #070b12 100%);
            color: #e5edf8;
        }
        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, rgba(11, 18, 31, 0.98), rgba(8, 13, 22, 0.98));
            border-right: 1px solid #243447;
            box-shadow: 14px 0 40px rgba(0, 0, 0, 0.24);
            min-width: 310px;
        }
        .block-container {
            padding-top: 1rem;
            padding-bottom: 2.5rem;
            max-width: 1600px;
        }
        h1, h2, h3 {
            color: #f8fbff;
            letter-spacing: 0;
        }
        .hero {
            position: relative;
            overflow: hidden;
            padding: 1.45rem 1.6rem;
            border: 1px solid rgba(87, 148, 242, 0.28);
            border-radius: 18px;
            background:
                linear-gradient(135deg, rgba(17, 24, 39, 0.96) 0%, rgba(13, 20, 32, 0.92) 56%, rgba(10, 18, 30, 0.96) 100%);
            box-shadow: 0 18px 55px rgba(0, 0, 0, 0.33), inset 0 1px 0 rgba(255,255,255,0.04);
            margin-bottom: 1.1rem;
        }
        .hero:after {
            content: "";
            position: absolute;
            inset: 0;
            background:
                linear-gradient(90deg, transparent, rgba(45, 212, 191, 0.08), transparent),
                repeating-linear-gradient(90deg, transparent 0 28px, rgba(255,255,255,0.025) 29px 30px);
            pointer-events: none;
        }
        .hero-title {
            position: relative;
            z-index: 1;
            font-size: 2.35rem;
            font-weight: 820;
            color: #f8fbff;
            margin: 0;
        }
        .hero-subtitle {
            position: relative;
            z-index: 1;
            color: #a8b3c7;
            margin-top: 0.35rem;
            margin-bottom: 0.9rem;
            font-size: 1.02rem;
        }
        .status-badge {
            position: relative;
            z-index: 1;
            display: inline-block;
            color: #9ff2d0;
            background: rgba(45, 212, 191, 0.12);
            border: 1px solid rgba(45, 212, 191, 0.36);
            border-radius: 999px;
            padding: 0.28rem 0.7rem;
            font-size: 0.78rem;
            font-weight: 700;
        }
        .hero-meta {
            position: relative;
            z-index: 1;
            color: #7f8ea3;
            font-size: 0.78rem;
            margin-left: 0.55rem;
        }
        .metric-card {
            position: relative;
            overflow: hidden;
            border: 1px solid rgba(87, 148, 242, 0.22);
            border-radius: 16px;
            background:
                radial-gradient(circle at 88% 18%, color-mix(in srgb, var(--accent, #5794f2) 20%, transparent), transparent 7.5rem),
                linear-gradient(145deg, rgba(16, 26, 42, 0.98), rgba(11, 18, 31, 0.96));
            padding: 1.05rem 1.05rem 0.95rem 1.05rem;
            min-height: 132px;
            box-shadow: 0 14px 35px rgba(0,0,0,0.28), inset 0 1px 0 rgba(255,255,255,0.035);
        }
        .metric-card:before {
            content: "";
            position: absolute;
            left: 0;
            top: 0;
            width: 4px;
            height: 100%;
            background: var(--accent, #5794f2);
            box-shadow: 0 0 18px var(--accent, #5794f2);
        }
        .metric-icon {
            float: right;
            color: var(--accent, #5794f2);
            font-size: 1.42rem;
            filter: drop-shadow(0 0 8px rgba(87,148,242,0.36));
        }
        .metric-label {
            color: #9fb0c7;
            font-size: 0.78rem;
            text-transform: uppercase;
            font-weight: 700;
            letter-spacing: 0.04em;
        }
        .metric-value {
            color: #f8fbff;
            font-size: 2.08rem;
            font-weight: 850;
            margin-top: 0.45rem;
            line-height: 1.05;
        }
        .metric-note {
            color: #7f8ea3;
            font-size: 0.78rem;
            margin-top: 0.25rem;
        }
        .metric-spark {
            height: 5px;
            width: 100%;
            border-radius: 999px;
            background: rgba(148, 163, 184, 0.12);
            margin-top: 0.75rem;
            overflow: hidden;
        }
        .metric-spark span {
            display: block;
            height: 100%;
            width: var(--spark, 70%);
            border-radius: 999px;
            background: linear-gradient(90deg, var(--accent, #5794f2), rgba(255,255,255,0.66));
            box-shadow: 0 0 15px var(--accent, #5794f2);
        }
        .insight-card {
            border: 1px solid rgba(87, 148, 242, 0.18);
            border-radius: 14px;
            background: linear-gradient(145deg, rgba(16,26,42,0.82), rgba(9,15,25,0.88));
            padding: 0.95rem 1rem;
            min-height: 96px;
            box-shadow: inset 0 1px 0 rgba(255,255,255,0.035);
        }
        .insight-label {
            color: #8ea0b8;
            font-size: 0.74rem;
            font-weight: 800;
            letter-spacing: 0.07em;
            text-transform: uppercase;
        }
        .insight-value {
            color: #f8fbff;
            font-size: 1.08rem;
            font-weight: 760;
            margin-top: 0.35rem;
        }
        .insight-note {
            color: #738196;
            font-size: 0.78rem;
            margin-top: 0.2rem;
        }
        .incident-card {
            position: relative;
            border: 1px solid rgba(87, 148, 242, 0.18);
            border-radius: 16px;
            background:
                radial-gradient(circle at 100% 0%, rgba(87,148,242,0.16), transparent 9rem),
                linear-gradient(145deg, rgba(16,26,42,0.92), rgba(8,13,22,0.94));
            padding: 1rem;
            min-height: 198px;
            box-shadow: 0 14px 34px rgba(0,0,0,0.20), inset 0 1px 0 rgba(255,255,255,0.035);
        }
        .incident-id {
            color: #8ea0b8;
            font-size: 0.73rem;
            font-weight: 800;
            letter-spacing: 0.08em;
            text-transform: uppercase;
        }
        .incident-title {
            color: #f8fbff;
            font-size: 1rem;
            font-weight: 760;
            margin-top: 0.35rem;
            line-height: 1.25;
        }
        .incident-meta {
            color: #9fb0c7;
            font-size: 0.8rem;
            margin-top: 0.45rem;
        }
        .incident-summary {
            color: #c9d5e7;
            font-size: 0.82rem;
            line-height: 1.4;
            margin-top: 0.7rem;
        }
        .incident-action {
            color: #9ff2d0;
            border-top: 1px solid rgba(148,163,184,0.16);
            margin-top: 0.85rem;
            padding-top: 0.65rem;
            font-size: 0.8rem;
        }
        .soc-cover {
            position: relative;
            overflow: hidden;
            border: 1px solid rgba(87, 148, 242, 0.24);
            border-radius: 24px;
            padding: 2rem;
            margin-bottom: 1.25rem;
            background:
                radial-gradient(circle at 88% 12%, rgba(45,212,191,0.20), transparent 20rem),
                radial-gradient(circle at 12% 8%, rgba(87,148,242,0.24), transparent 22rem),
                linear-gradient(145deg, rgba(14,23,38,0.98), rgba(7,11,18,0.98));
            box-shadow: 0 24px 70px rgba(0,0,0,0.36), inset 0 1px 0 rgba(255,255,255,0.045);
        }
        .soc-cover:after {
            content: "";
            position: absolute;
            inset: 0;
            background:
                linear-gradient(90deg, transparent, rgba(255,255,255,0.035), transparent),
                repeating-linear-gradient(0deg, transparent 0 34px, rgba(255,255,255,0.025) 35px 36px);
            pointer-events: none;
        }
        .soc-cover-content {
            position: relative;
            z-index: 1;
            max-width: 980px;
        }
        .soc-cover-title {
            color: #f8fbff;
            font-size: clamp(2.4rem, 5vw, 4.8rem);
            font-weight: 880;
            line-height: 0.95;
            margin: 0.65rem 0 0.85rem;
            letter-spacing: 0;
        }
        .soc-cover-subtitle {
            color: #b9c7da;
            font-size: 1.18rem;
            line-height: 1.55;
            max-width: 900px;
            margin-bottom: 1rem;
        }
        .cover-badge {
            display: inline-block;
            color: #dff8ff;
            border: 1px solid rgba(87,148,242,0.28);
            background: rgba(15,23,42,0.52);
            border-radius: 999px;
            padding: 0.34rem 0.72rem;
            margin: 0.18rem 0.22rem 0.18rem 0;
            font-size: 0.78rem;
            font-weight: 750;
        }
        .landing-card {
            border: 1px solid rgba(87,148,242,0.18);
            border-radius: 16px;
            background:
                radial-gradient(circle at 100% 0%, rgba(45,212,191,0.10), transparent 8rem),
                linear-gradient(145deg, rgba(16,26,42,0.86), rgba(8,13,22,0.92));
            padding: 1rem;
            min-height: 142px;
            box-shadow: 0 14px 34px rgba(0,0,0,0.18), inset 0 1px 0 rgba(255,255,255,0.03);
        }
        .landing-card-title {
            color: #f8fbff;
            font-size: 0.98rem;
            font-weight: 780;
            margin-bottom: 0.45rem;
        }
        .landing-card-body {
            color: #aebbd0;
            font-size: 0.84rem;
            line-height: 1.42;
        }
        .workflow-row {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 0.85rem;
            margin: 0.65rem 0 1.2rem;
        }
        .workflow-step {
            border: 1px solid rgba(45,212,191,0.20);
            border-radius: 14px;
            background: linear-gradient(145deg, rgba(16,26,42,0.84), rgba(10,18,30,0.90));
            padding: 0.95rem;
            min-height: 104px;
            position: relative;
        }
        .workflow-step:after {
            content: "→";
            color: rgba(45,212,191,0.58);
            position: absolute;
            right: -0.62rem;
            top: 40%;
            font-weight: 900;
        }
        .workflow-step:nth-child(4n):after,
        .workflow-step:last-child:after {
            content: "";
        }
        .workflow-index {
            color: #7dd3fc;
            font-size: 0.72rem;
            font-weight: 850;
            letter-spacing: 0.08em;
            text-transform: uppercase;
        }
        .workflow-title {
            color: #f8fbff;
            font-weight: 760;
            margin-top: 0.35rem;
        }
        .workflow-note {
            color: #8ea0b8;
            font-size: 0.78rem;
            margin-top: 0.25rem;
        }
        @media (max-width: 900px) {
            .workflow-row {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
            .workflow-step:after {
                content: "";
            }
        }
        .panel {
            border: 1px solid rgba(87, 148, 242, 0.18);
            border-radius: 16px;
            background: linear-gradient(180deg, rgba(16, 26, 42, 0.96), rgba(11, 18, 31, 0.96));
            padding: 1.05rem;
            margin: 0.5rem 0 1.1rem 0;
            box-shadow: 0 16px 40px rgba(0,0,0,0.22);
        }
        .panel-title {
            color: #f8fbff;
            font-weight: 780;
            margin-bottom: 0.85rem;
            font-size: 1rem;
        }
        .badge {
            display: inline-block;
            border-radius: 999px;
            padding: 0.18rem 0.55rem;
            font-size: 0.75rem;
            font-weight: 800;
            color: #0b0f14;
        }
        table.soc-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.86rem;
        }
        table.soc-table th {
            color: #9ca3af;
            text-align: left;
            border-bottom: 1px solid #263445;
            padding: 0.55rem;
            font-weight: 750;
        }
        table.soc-table td {
            color: #d8dee9;
            border-bottom: 1px solid #1f2937;
            padding: 0.55rem;
            vertical-align: top;
        }
        div[data-testid="stDataFrame"] {
            border: 1px solid rgba(87, 148, 242, 0.18);
            border-radius: 14px;
            overflow: hidden;
        }
        div[data-testid="stPlotlyChart"] {
            border: 1px solid rgba(87, 148, 242, 0.16);
            border-radius: 16px;
            background: linear-gradient(180deg, rgba(16, 26, 42, 0.72), rgba(8, 13, 22, 0.64));
            box-shadow: 0 14px 34px rgba(0,0,0,0.20);
            padding: 0.25rem;
        }
        .sidebar-brand {
            border: 1px solid rgba(87, 148, 242, 0.22);
            border-radius: 16px;
            background: rgba(16, 26, 42, 0.76);
            padding: 1rem;
            margin-bottom: 1rem;
        }
        .sidebar-brand-title {
            color: #f8fbff;
            font-weight: 820;
            font-size: 1rem;
        }
        .sidebar-brand-subtitle {
            color: #94a3b8;
            font-size: 0.78rem;
            margin-top: 0.2rem;
        }
        .nav-section {
            color: #6f8098;
            font-size: 0.72rem;
            font-weight: 800;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            margin: 1.05rem 0 0.28rem;
        }
        [data-testid="stSidebar"] div[role="radiogroup"] {
            gap: 0.22rem;
        }
        [data-testid="stSidebar"] label[data-baseweb="radio"] {
            width: 100%;
            border: 1px solid rgba(87,148,242,0.12);
            border-radius: 11px;
            padding: 0.45rem 0.55rem;
            margin: 0.12rem 0;
            background: rgba(15,23,42,0.38);
            transition: all 140ms ease;
        }
        [data-testid="stSidebar"] label[data-baseweb="radio"]:hover {
            border-color: rgba(45,212,191,0.35);
            background: rgba(30,41,59,0.58);
            transform: translateX(2px);
        }
        [data-testid="stSidebar"] label[data-baseweb="radio"] > div:first-child {
            display: none;
        }
        [data-testid="stSidebar"] label[data-baseweb="radio"] p {
            color: #c8d3e3;
            font-weight: 650;
            font-size: 0.88rem;
        }
        .section-caption {
            color: #8ea0b8;
            margin: -0.25rem 0 1rem;
            font-size: 0.9rem;
        }
        div.stButton > button, div.stDownloadButton > button {
            border-radius: 10px;
            border: 1px solid rgba(87,148,242,0.28);
            background: linear-gradient(135deg, rgba(24,37,58,0.96), rgba(16,26,42,0.96));
            color: #e5edf8;
            box-shadow: 0 8px 20px rgba(0,0,0,0.18);
        }
        div.stButton > button:hover, div.stDownloadButton > button:hover {
            border-color: rgba(45,212,191,0.58);
            color: #ffffff;
            box-shadow: 0 0 18px rgba(45,212,191,0.14);
        }
        div[data-baseweb="select"] > div,
        div[data-baseweb="input"] > div,
        textarea {
            border-radius: 10px !important;
            border-color: rgba(87,148,242,0.24) !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
