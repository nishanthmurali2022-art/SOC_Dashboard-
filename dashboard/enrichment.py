"""Optional IPinfo enrichment helpers."""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request

import pandas as pd
import streamlit as st

from config import ENRICHMENT_FIELDS, UNKNOWN
from secrets_manager import get_ipinfo_token

def empty_enrichment() -> dict[str, str]:
    """Return safe enrichment placeholders."""
    return {field: UNKNOWN for field in ENRICHMENT_FIELDS}


def is_public_ip(ip: str) -> bool:
    """Return True only for public IPs that should be sent to IPinfo."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


@st.cache_data(show_spinner=False)
def enrich_ip(ip: str, token: str | None = None) -> dict[str, str]:
    """Look up one public IP with IPinfo using the Python standard library."""
    if not is_public_ip(ip):
        return empty_enrichment()

    url = f"https://ipinfo.io/{ip}/json"
    if token:
        query_string = urllib.parse.urlencode({"token": token})
        url = f"{url}?{query_string}"

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "calix-secops-prep-dashboard/1.0"},
    )

    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            data = json.load(response)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError, OSError):
        return empty_enrichment()

    if not isinstance(data, dict):
        return empty_enrichment()

    return {
        field: str(data.get(field) or UNKNOWN)
        for field in ENRICHMENT_FIELDS
    }


def add_ip_enrichment(df: pd.DataFrame, enabled: bool) -> pd.DataFrame:
    """Add IPinfo fields to alert rows without enriching private/internal IPs."""
    enriched_df = df.copy()

    if "source_ip" not in enriched_df.columns:
        for field in ENRICHMENT_FIELDS:
            enriched_df[field] = UNKNOWN
        return enriched_df

    token = get_ipinfo_token() if enabled else None
    unique_ips = enriched_df["source_ip"].dropna().astype(str).unique()
    enrichment_by_ip = {
        ip: enrich_ip(ip, token) if enabled else empty_enrichment()
        for ip in unique_ips
    }

    for field in ENRICHMENT_FIELDS:
        enriched_df[field] = (
            enriched_df["source_ip"]
            .astype(str)
            .map(lambda ip: enrichment_by_ip.get(ip, empty_enrichment())[field])
        )

    return enriched_df
