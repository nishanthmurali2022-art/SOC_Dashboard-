"""Data loading and local CSV persistence helpers."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from config import ENRICHMENT_FIELDS, UNKNOWN

@st.cache_data
def load_alerts(csv_path: str) -> pd.DataFrame:
    """Load alert data from CSV and normalize common fields."""
    df = pd.read_csv(csv_path)

    if "severity" in df.columns:
        df["severity"] = df["severity"].fillna(UNKNOWN).astype(str).str.strip().str.title()
    if "risk_score" in df.columns:
        df["risk_score"] = pd.to_numeric(df["risk_score"], errors="coerce").fillna(0)
    if "event_count" in df.columns:
        df["event_count"] = pd.to_numeric(df["event_count"], errors="coerce").fillna(0).astype(int)
    if "suppressed" in df.columns:
        df["suppressed"] = df["suppressed"].fillna(False).astype(str).str.lower().isin(["true", "1", "yes"])
    if "threat_intel_match" in df.columns:
        df["threat_intel_match"] = df["threat_intel_match"].fillna(False).astype(str).str.lower().isin(["true", "1", "yes"])

    return df


@st.cache_data
def load_report(report_path: str) -> str | None:
    """Load a Markdown analyst report if one exists."""
    path = Path(report_path)
    if not path.exists():
        return None

    return path.read_text(encoding="utf-8")


@st.cache_data
def load_csv_if_exists(csv_path: str) -> pd.DataFrame | None:
    """Load an optional CSV file."""
    path = Path(csv_path)
    if not path.exists():
        return None

    return pd.read_csv(path)


@st.cache_data
def load_rule_files(rules_dir: str) -> dict[str, str]:
    """Load Sigma-style YAML rules as plain text."""
    path = Path(rules_dir)
    if not path.exists():
        return {}

    return {
        rule_path.name: rule_path.read_text(encoding="utf-8")
        for rule_path in sorted(path.glob("*.yml"))
    }


def ensure_reviews_file(reviews_path: Path) -> None:
    """Create the alert review CSV if it does not exist."""
    if reviews_path.exists():
        return

    reviews_path.parent.mkdir(parents=True, exist_ok=True)
    reviews_path.write_text(
        "alert_id,status,false_positive_reason,analyst_notes,updated_at\n",
        encoding="utf-8",
    )


@st.cache_data
def load_reviews(reviews_path: str) -> pd.DataFrame:
    """Load analyst review data from CSV."""
    ensure_reviews_file(Path(reviews_path))
    return pd.read_csv(reviews_path).fillna("")


def save_review(
    reviews_path: Path,
    alert_id: str,
    status: str,
    false_positive_reason: str,
    analyst_notes: str,
) -> None:
    """Upsert one analyst review row into the CSV file."""
    ensure_reviews_file(reviews_path)
    reviews_df = pd.read_csv(reviews_path).fillna("")
    reviews_df = reviews_df[reviews_df["alert_id"] != alert_id]
    new_row = pd.DataFrame([{
        "alert_id": alert_id,
        "status": status,
        "false_positive_reason": false_positive_reason,
        "analyst_notes": analyst_notes,
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }])
    pd.concat([reviews_df, new_row], ignore_index=True).to_csv(reviews_path, index=False)
    load_reviews.clear()
