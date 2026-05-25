#!/usr/bin/env python3
"""Parse web access logs and summarize simple reconnaissance detections."""

from __future__ import annotations

import argparse
import csv
import re
from collections import defaultdict
from pathlib import Path


SENSITIVE_PATHS = {
    "/.env",
    "/admin",
    "/wp-admin",
    "/phpmyadmin",
    "/config.php",
    "/backup.zip",
    "/server-status",
    "/.git/config",
}

WEB_ACCESS_RE = re.compile(
    r'^(?P<source_ip>\d{1,3}(?:\.\d{1,3}){3}) - - '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) HTTP/1\.1" '
    r'(?P<status_code>\d{3}) (?P<response_size>\d+) '
    r'"[^"]*" "(?P<user_agent>[^"]*)"$'
)


def parse_web_access_log(log_path: Path) -> list[dict[str, str]]:
    """Parse Apache/Nginx-style web access log lines into dictionaries."""
    events: list[dict[str, str]] = []

    for line_number, line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), 1):
        match = WEB_ACCESS_RE.match(line)
        if not match:
            continue

        event = match.groupdict()
        event["line_number"] = str(line_number)
        events.append(event)

    return events


def severity_for_web_activity(not_found_count: int, sensitive_path_hits: int) -> str:
    """Assign a simple severity based on web recon and sensitive probing volume."""
    if not_found_count >= 12 and sensitive_path_hits >= 4:
        return "Critical"
    if not_found_count >= 12 or sensitive_path_hits >= 4:
        return "High"
    if not_found_count >= 3 or sensitive_path_hits > 0:
        return "Medium"
    return "Low"


def detection_types(not_found_count: int, sensitive_path_hits: int) -> list[str]:
    """Return detection labels for one source IP."""
    detections: list[str] = []

    if not_found_count >= 12:
        detections.append("Web Recon Scanning")
    if sensitive_path_hits >= 4:
        detections.append("Sensitive Path Probing")
    if not detections:
        detections.append("Low Severity Noise")

    return detections


def summarize_web_events(events: list[dict[str, str]]) -> list[dict[str, str]]:
    """Group parsed web events by source IP and calculate detection fields."""
    grouped_events: dict[str, list[dict[str, str]]] = defaultdict(list)

    for event in events:
        grouped_events[event["source_ip"]].append(event)

    summary_rows: list[dict[str, str]] = []

    for source_ip, ip_events in grouped_events.items():
        not_found_count = sum(event["status_code"] == "404" for event in ip_events)
        sensitive_paths = sorted({
            event["path"]
            for event in ip_events
            if event["path"] in SENSITIVE_PATHS
        })
        sensitive_path_hits = sum(event["path"] in SENSITIVE_PATHS for event in ip_events)
        detections = detection_types(not_found_count, sensitive_path_hits)

        summary_rows.append({
            "source_ip": source_ip,
            "total_requests": str(len(ip_events)),
            "not_found_count": str(not_found_count),
            "sensitive_path_hits": str(sensitive_path_hits),
            "detection_types": ";".join(detections),
            "severity": severity_for_web_activity(not_found_count, sensitive_path_hits),
            "sample_paths": ";".join(sensitive_paths[:8]) or "None",
        })

    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    return sorted(
        summary_rows,
        key=lambda row: (
            severity_order.get(row["severity"], 99),
            -int(row["not_found_count"]),
            -int(row["sensitive_path_hits"]),
            row["source_ip"],
        ),
    )


def write_csv(rows: list[dict[str, str]], output_path: Path, fieldnames: list[str]) -> None:
    """Write a list of dictionaries to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse web access logs for recon activity.")
    parser.add_argument("log_file", type=Path, help="Path to a web access log file.")
    parser.add_argument(
        "--events-output",
        type=Path,
        default=Path("output/web_access_events.csv"),
        help="Parsed event CSV output path.",
    )
    parser.add_argument(
        "--summary-output",
        type=Path,
        default=Path("output/web_detection_summary.csv"),
        help="Detection summary CSV output path.",
    )
    args = parser.parse_args()

    events = parse_web_access_log(args.log_file)
    summary_rows = summarize_web_events(events)

    write_csv(
        events,
        args.events_output,
        ["source_ip", "timestamp", "method", "path", "status_code", "response_size", "user_agent", "line_number"],
    )
    write_csv(
        summary_rows,
        args.summary_output,
        [
            "source_ip",
            "total_requests",
            "not_found_count",
            "sensitive_path_hits",
            "detection_types",
            "severity",
            "sample_paths",
        ],
    )

    print(f"Parsed web events: {len(events)}")
    print(f"Unique source IPs: {len(summary_rows)}")
    print(f"Summary written to: {args.summary_output}")


if __name__ == "__main__":
    main()
