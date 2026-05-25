"""Plotly chart builders for the SOC dashboard."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from config import PLOTLY_TEMPLATE, SEVERITY_COLORS, SEVERITY_ORDER, SOC_COLORS, UNKNOWN
from ai_helpers import severity_value


def plotly_layout(fig) -> None:
    """Apply a consistent dark SOC chart style."""
    fig.update_layout(
        template=PLOTLY_TEMPLATE,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color=SOC_COLORS["text"],
        title_font=dict(size=18, color="#f8fbff", family="Inter, sans-serif"),
        margin=dict(l=28, r=28, t=68, b=38),
        legend_title_text="",
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(size=11)),
        hoverlabel=dict(bgcolor="#111827", bordercolor="#334155", font_color="#e5edf8"),
    )
    fig.update_xaxes(gridcolor="rgba(148, 163, 184, 0.12)", zerolinecolor="rgba(148, 163, 184, 0.18)")
    fig.update_yaxes(gridcolor="rgba(148, 163, 184, 0.12)", zerolinecolor="rgba(148, 163, 184, 0.18)")


def chart_title(title: str, subtitle: str = "") -> str:
    """Create a Plotly title with a subtle subtitle."""
    if not subtitle:
        return title
    return f"{title}<br><sup style='color:#94a3b8'>{subtitle}</sup>"


def severity_counts_df(df: pd.DataFrame) -> pd.DataFrame:
    """Return severity counts in a stable order."""
    if "severity" not in df.columns:
        return pd.DataFrame({"severity": [], "count": []})
    counts = df["severity"].value_counts().reindex(["Critical", "High", "Medium", "Low"], fill_value=0).reset_index()
    counts.columns = ["severity", "count"]
    return counts


def build_severity_donut(df: pd.DataFrame, title: str = "Severity Distribution"):
    """Build a premium severity donut chart."""
    counts = severity_counts_df(df)
    total = int(counts["count"].sum()) if not counts.empty else 0
    critical_high = int(counts[counts["severity"].isin(["Critical", "High"])]["count"].sum()) if not counts.empty else 0
    fig = go.Figure(
        data=[
            go.Pie(
                labels=counts["severity"],
                values=counts["count"],
                hole=0.66,
                marker=dict(colors=[SEVERITY_COLORS.get(label, "#94a3b8") for label in counts["severity"]]),
                textinfo="label+value",
                textfont=dict(size=12),
                hovertemplate="<b>%{label}</b><br>Alerts: %{value}<br>%{percent}<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        title=chart_title(title, f"{critical_high} Critical/High alerts across {total} total signals"),
        annotations=[
            dict(text=f"<b>{total}</b><br><span style='font-size:11px;color:#94a3b8'>alerts</span>", x=0.5, y=0.5, font_size=28, showarrow=False)
        ],
        showlegend=False,
    )
    plotly_layout(fig)
    return fig


def build_alert_type_ranked_bar(df: pd.DataFrame, title: str = "Ranked Alert Types"):
    """Build a horizontal ranked alert type chart."""
    if "alert_type" not in df.columns:
        return go.Figure()
    counts = df["alert_type"].value_counts().reset_index()
    counts.columns = ["alert_type", "count"]
    counts = counts.sort_values("count", ascending=True)
    fig = px.bar(
        counts,
        x="count",
        y="alert_type",
        orientation="h",
        text="count",
        color="count",
        color_continuous_scale=["#243447", SOC_COLORS["blue"], SOC_COLORS["cyan"]],
        title=chart_title(title, "Ranked by detection volume"),
    )
    fig.update_traces(marker_line_width=0, textposition="outside", cliponaxis=False)
    fig.update_layout(coloraxis_showscale=False)
    plotly_layout(fig)
    return fig


def build_log_source_treemap(df: pd.DataFrame):
    """Build log source contribution treemap."""
    if not {"log_source", "severity"}.issubset(df.columns):
        return go.Figure()
    fig = px.treemap(
        df,
        path=["log_source", "severity"],
        color="severity",
        color_discrete_map=SEVERITY_COLORS,
        title=chart_title("Log Source Contribution", "Normalized feeds broken down by severity"),
    )
    fig.update_traces(root_color="rgba(0,0,0,0)", marker_line_color="#0b1220", marker_line_width=2)
    plotly_layout(fig)
    return fig


def build_risk_histogram(df: pd.DataFrame):
    """Build a polished risk score distribution chart."""
    if "risk_score" not in df.columns:
        return go.Figure()
    fig = px.histogram(
        df,
        x="risk_score",
        nbins=10,
        marginal="box",
        color_discrete_sequence=[SOC_COLORS["blue"]],
        title=chart_title("Risk Score Distribution", "Histogram with compact box-plot outlier context"),
    )
    fig.update_traces(marker_line_color="rgba(255,255,255,0.18)", marker_line_width=1)
    plotly_layout(fig)
    return fig


def build_source_ip_risk_scatter(df: pd.DataFrame):
    """Build a source IP risk scatter using alert volume and max risk."""
    if not {"source_ip", "risk_score", "severity"}.issubset(df.columns):
        return go.Figure()
    working = df.copy()
    working["severity_points"] = working["severity"].map(severity_value)
    grouped = (
        working.groupby("source_ip")
        .agg(
            alert_count=("source_ip", "size"),
            max_risk_score=("risk_score", "max"),
            highest_severity_points=("severity_points", "max"),
            threat_intel_matches=("threat_intel_match", "sum") if "threat_intel_match" in working.columns else ("source_ip", "size"),
        )
        .reset_index()
    )
    severity_name = {value: key for key, value in SEVERITY_ORDER.items()}
    grouped["highest_severity"] = grouped["highest_severity_points"].map(severity_name).fillna(UNKNOWN)
    fig = px.scatter(
        grouped,
        x="alert_count",
        y="max_risk_score",
        size="alert_count",
        color="highest_severity",
        color_discrete_map=SEVERITY_COLORS,
        hover_data=["source_ip", "threat_intel_matches"],
        title=chart_title("Source IP Risk Constellation", "Alert volume vs maximum observed risk score"),
    )
    fig.update_traces(marker=dict(line=dict(width=1.5, color="rgba(255,255,255,0.35)"), opacity=0.84))
    plotly_layout(fig)
    return fig


def build_sankey_flow(df: pd.DataFrame, columns: list[str], title: str):
    """Build a Sankey flow from ordered categorical columns."""
    if df.empty or not set(columns).issubset(df.columns):
        return go.Figure()
    labels: list[str] = []
    label_index: dict[str, int] = {}
    label_columns: list[str] = []
    sources: list[int] = []
    targets: list[int] = []
    values: list[int] = []

    def get_label(value: object, column: str) -> int:
        label = f"{column}: {value}"
        if label not in label_index:
            label_index[label] = len(labels)
            labels.append(label)
            label_columns.append(column)
        return label_index[label]

    for left, right in zip(columns, columns[1:]):
        pair_counts = df.groupby([left, right]).size().reset_index(name="count")
        for _, row in pair_counts.iterrows():
            sources.append(get_label(row[left], left))
            targets.append(get_label(row[right], right))
            values.append(int(row["count"]))

    palette_by_column = {
        columns[0]: "rgba(87,148,242,0.82)",
        columns[1]: "rgba(45,212,191,0.78)" if len(columns) > 1 else "rgba(87,148,242,0.82)",
        columns[2]: "rgba(184,119,242,0.78)" if len(columns) > 2 else "rgba(45,212,191,0.78)",
    }
    node_colors = [palette_by_column.get(column, "rgba(148,163,184,0.72)") for column in label_columns]
    link_colors = [
        "rgba(242,73,92,0.24)" if "Critical" in labels[target] else
        "rgba(255,152,48,0.22)" if "High" in labels[target] else
        "rgba(45,212,191,0.18)"
        for target in targets
    ]

    fig = go.Figure(
        data=[
            go.Sankey(
                arrangement="snap",
                node=dict(
                    pad=20,
                    thickness=18,
                    line=dict(color="rgba(255,255,255,0.18)", width=0.5),
                    label=[label.split(": ", 1)[1] for label in labels],
                    color=node_colors,
                ),
                link=dict(
                    source=sources,
                    target=targets,
                    value=values,
                    color=link_colors,
                ),
            )
        ]
    )
    fig.update_layout(title=chart_title(title, "Relationship flow across normalized SOC entities"))
    plotly_layout(fig)
    return fig


def build_heatmap(df: pd.DataFrame, row_column: str, col_column: str, title: str):
    """Build a count heatmap."""
    if not {row_column, col_column}.issubset(df.columns):
        return go.Figure()
    pivot = pd.crosstab(df[row_column], df[col_column])
    fig = px.imshow(
        pivot,
        text_auto=True,
        aspect="auto",
        color_continuous_scale=["#101a2a", SOC_COLORS["blue"], SOC_COLORS["cyan"]],
        title=chart_title(title, f"{len(pivot.index)} rows × {len(pivot.columns)} columns"),
    )
    fig.update_layout(coloraxis_colorbar=dict(title="Alerts"))
    plotly_layout(fig)
    return fig


def soc_risk_posture_score(df: pd.DataFrame) -> int:
    """Calculate a simple executive SOC risk posture score from alert mix."""
    if df.empty:
        return 0
    critical = int((df["severity"] == "Critical").sum()) if "severity" in df.columns else 0
    high = int((df["severity"] == "High").sum()) if "severity" in df.columns else 0
    avg_risk = float(pd.to_numeric(df.get("risk_score", pd.Series([0])), errors="coerce").fillna(0).mean())
    score = min(100, round(avg_risk * 0.55 + critical * 12 + high * 6))
    return int(score)


def build_risk_gauge(df: pd.DataFrame):
    """Build a SOC risk posture gauge."""
    score = soc_risk_posture_score(df)
    critical = int((df["severity"] == "Critical").sum()) if "severity" in df.columns else 0
    high = int((df["severity"] == "High").sum()) if "severity" in df.columns else 0
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number+delta",
            value=score,
            number={"suffix": "/100", "font": {"size": 34}},
            delta={"reference": 55, "increasing": {"color": SOC_COLORS["red"]}, "decreasing": {"color": SOC_COLORS["green"]}},
            title={"text": chart_title("SOC Risk Posture Score", f"Driven by {critical} Critical and {high} High alerts")},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#94a3b8"},
                "bar": {"color": SOC_COLORS["cyan"] if score < 70 else SOC_COLORS["orange"] if score < 90 else SOC_COLORS["red"]},
                "bgcolor": "rgba(16,26,42,0.8)",
                "borderwidth": 1,
                "bordercolor": "#243447",
                "steps": [
                    {"range": [0, 45], "color": "rgba(115,191,105,0.22)"},
                    {"range": [45, 75], "color": "rgba(242,204,12,0.20)"},
                    {"range": [75, 100], "color": "rgba(242,73,92,0.22)"},
                ],
                "threshold": {
                    "line": {"color": "#f8fbff", "width": 3},
                    "thickness": 0.72,
                    "value": score,
                },
            },
        )
    )
    plotly_layout(fig)
    return fig


def build_mitre_sunburst(df: pd.DataFrame, title: str = "MITRE Tactic → Technique Coverage"):
    """Build a MITRE tactic/technique sunburst."""
    if not {"mitre_tactic", "mitre_technique", "mitre_id"}.issubset(df.columns):
        return go.Figure()
    mitre_df = df.groupby(["mitre_tactic", "mitre_technique", "mitre_id"]).size().reset_index(name="alert_count")
    fig = px.sunburst(
        mitre_df,
        path=["mitre_tactic", "mitre_technique", "mitre_id"],
        values="alert_count",
        color="mitre_tactic",
        title=chart_title(title, "Tactic → Technique → Technique ID alert coverage"),
    )
    fig.update_traces(insidetextorientation="radial")
    plotly_layout(fig)
    return fig
