"""Streamlit secret access helpers."""

from __future__ import annotations

import streamlit as st

def get_ipinfo_token() -> str | None:
    """Read an optional IPinfo token from Streamlit secrets."""
    try:
        token = st.secrets.get("IPINFO_TOKEN")
    except (FileNotFoundError, KeyError):
        return None

    return str(token) if token else None


def get_openai_api_key() -> str | None:
    """Read an optional OpenAI API key from Streamlit secrets."""
    try:
        api_key = st.secrets.get("OPENAI_API_KEY")
    except (FileNotFoundError, KeyError):
        return None

    return str(api_key) if api_key else None


def get_webhook_url() -> str | None:
    """Read an optional webhook URL from Streamlit secrets."""
    try:
        webhook_url = st.secrets.get("WEBHOOK_URL")
    except (FileNotFoundError, KeyError):
        return None

    return str(webhook_url) if webhook_url else None
