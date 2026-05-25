#!/usr/bin/env python3
"""Parse SSH failed-login events and flag likely brute-force sources."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path


UNKNOWN = "Unknown"
ENRICHMENT_FIELDS = ["country", "region", "city", "org", "loc"]

COLORS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "red": "\033[31m",
    "cyan": "\033[36m",
}

FAILED_LOGIN_RE = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed password for "
    r"(?:(?:invalid user )?(?P<user>\S+))\s+from\s+"
    r"(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<src_port>\d+)\s+ssh2$"
)


def unknown_enrichment() -> dict[str, str]:
    """Return empty enrichment values using a consistent placeholder."""
    return {field: UNKNOWN for field in ENRICHMENT_FIELDS}


def colorize(text: str, color: str, enabled: bool) -> str:
    """Wrap text in an ANSI color code when color output is enabled."""
    if not enabled:
        return text

    return f"{COLORS[color]}{text}{COLORS['reset']}"


def severity_for_attempts(attempts: int, threshold: int) -> str:
    """Map source-IP attempt counts to Low, Medium, or High severity."""
    if attempts >= threshold * 2:
        return "High"
    if attempts >= threshold:
        return "Medium"
    return "Low"


def format_severity(severity: str, use_color: bool, width: int | None = None) -> str:
    """Return a colorized severity label."""
    colors = {
        "Low": "green",
        "Medium": "yellow",
        "High": "red",
    }
    label = f"{severity:<{width}}" if width else severity
    return colorize(label, colors[severity], use_color)


def parse_failed_logins(log_path: Path) -> list[dict[str, str]]:
    """Return parsed SSH failed-login events from an auth log."""
    events: list[dict[str, str]] = []

    for line_number, line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), 1):
        match = FAILED_LOGIN_RE.match(line)
        if not match:
            continue

        event = match.groupdict()
        event["line_number"] = str(line_number)
        events.append(event)

    return events


def is_public_ip(ip: str) -> bool:
    """Return True when the IP is safe to look up with an external service."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def enrich_ip(ip: str, cache: dict[str, dict[str, str]]) -> dict[str, str]:
    """Look up IPinfo details for one IP, caching and safely handling failures."""
    if ip in cache:
        return cache[ip]

    if not is_public_ip(ip):
        cache[ip] = unknown_enrichment()
        return cache[ip]

    url = f"https://ipinfo.io/{ip}/json"
    request = urllib.request.Request(url, headers={"User-Agent": "calix-secops-prep/1.0"})

    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            data = json.load(response)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError, OSError):
        cache[ip] = unknown_enrichment()
        return cache[ip]

    if not isinstance(data, dict):
        cache[ip] = unknown_enrichment()
        return cache[ip]

    cache[ip] = {
        field: str(data.get(field) or UNKNOWN)
        for field in ENRICHMENT_FIELDS
    }
    return cache[ip]


def add_enrichment(events: list[dict[str, str]], enabled: bool) -> None:
    """Add IPinfo enrichment fields to each event when requested."""
    cache: dict[str, dict[str, str]] = {}

    for event in events:
        enrichment = enrich_ip(event["src_ip"], cache) if enabled else unknown_enrichment()
        event.update(enrichment)


def write_csv(events: list[dict[str, str]], output_path: Path) -> None:
    """Write parsed failed-login events to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "timestamp",
        "host",
        "user",
        "src_ip",
        "src_port",
        "line_number",
        *ENRICHMENT_FIELDS,
    ]

    with output_path.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(events)


def write_json(events: list[dict[str, str]], output_path: Path) -> None:
    """Write parsed failed-login events to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as json_file:
        json.dump(events, json_file, indent=2)
        json_file.write("\n")


def default_output_path(output_format: str) -> Path:
    """Return the default output path for the requested export format."""
    extension = "json" if output_format == "json" else "csv"
    return Path(f"output/failed_ssh_logins.{extension}")


def write_events(events: list[dict[str, str]], output_path: Path, output_format: str) -> None:
    """Write parsed failed-login events in the requested format."""
    if output_format == "json":
        write_json(events, output_path)
        return

    write_csv(events, output_path)


def summarize(
    events: list[dict[str, str]],
    threshold: int,
    use_color: bool = True,
    show_enrichment: bool = False,
) -> str:
    """Build a formatted summary of failed-login activity."""
    attempts_by_ip = Counter(event["src_ip"] for event in events)
    attempts_by_user = Counter(event["user"] for event in events)
    suspicious = [
        (ip, count)
        for ip, count in attempts_by_ip.most_common()
        if count >= threshold
    ]

    title = colorize("SSH Failed Login Analysis", "bold", use_color)
    divider = colorize("=" * 56, "cyan", use_color)
    muted_divider = colorize("-" * 56, "dim", use_color)

    lines = [
        divider,
        title,
        divider,
        f"{'Total failed SSH logins':<30} {len(events):>5}",
        f"{'Unique source IPs':<30} {len(attempts_by_ip):>5}",
        f"{'Unique usernames':<30} {len(attempts_by_user):>5}",
        f"{'Brute-force threshold':<30} {threshold:>5}",
        "",
        colorize("Source IP Severity", "bold", use_color),
        muted_divider,
        f"{'Severity':<12} {'Source IP':<18} {'Attempts':>8}",
        muted_divider,
    ]

    if attempts_by_ip:
        for ip, count in attempts_by_ip.most_common():
            severity = severity_for_attempts(count, threshold)
            lines.append(f"{format_severity(severity, use_color, 12)} {ip:<18} {count:>8}")
    else:
        lines.append("No failed SSH login attempts found.")

    lines.extend([
        "",
        colorize("Top Usernames", "bold", use_color),
        muted_divider,
        f"{'Username':<24} {'Attempts':>8}",
        muted_divider,
    ])

    if attempts_by_user:
        lines.extend(f"{user:<24} {count:>8}" for user, count in attempts_by_user.most_common())
    else:
        lines.append("No usernames found.")

    if show_enrichment:
        lines.extend([
            "",
            colorize("IP Enrichment", "bold", use_color),
            muted_divider,
            f"{'Source IP':<18} {'Country':<10} {'Region':<18} {'City':<18} {'Org':<24}",
            muted_divider,
        ])

        if attempts_by_ip:
            for ip, _count in attempts_by_ip.most_common():
                event = next(event for event in events if event["src_ip"] == ip)
                lines.append(
                    f"{ip:<18} "
                    f"{event.get('country', UNKNOWN):<10} "
                    f"{event.get('region', UNKNOWN):<18} "
                    f"{event.get('city', UNKNOWN):<18} "
                    f"{event.get('org', UNKNOWN):<24}"
                )
        else:
            lines.append("No IPs available for enrichment.")

    lines.extend([
        "",
        colorize(f"Alerts ({threshold}+ attempts)", "bold", use_color),
        muted_divider,
    ])

    if suspicious:
        for ip, count in suspicious:
            severity = severity_for_attempts(count, threshold)
            severity_label = format_severity(severity, use_color)
            lines.append(f"[{severity_label}] {ip} generated {count} failed SSH login attempts.")
    else:
        lines.append(f"[{format_severity('Low', use_color)}] No source IPs met the alert threshold.")

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse SSH failed-login events from auth logs.")
    parser.add_argument("log_file", type=Path, help="Path to an auth log file.")
    parser.add_argument(
        "--output",
        type=Path,
        help="Output path. Defaults to output/failed_ssh_logins.csv or .json based on --format.",
    )
    parser.add_argument(
        "--format",
        choices=("csv", "json"),
        default="csv",
        help="Export format for parsed events. Defaults to csv.",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Minimum failed attempts from one IP to flag as suspicious.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color in terminal output.",
    )
    parser.add_argument(
        "--enrich",
        action="store_true",
        help="Enrich unique source IPs with IPinfo data. Disabled by default.",
    )
    args = parser.parse_args()

    events = parse_failed_logins(args.log_file)
    add_enrichment(events, enabled=args.enrich)
    output_path = args.output or default_output_path(args.format)
    write_events(events, output_path, args.format)
    print(summarize(
        events,
        args.threshold,
        use_color=not args.no_color,
        show_enrichment=args.enrich,
    ))
    label = f"{args.format.upper()} written to:"
    print(f"\n{colorize(label, 'cyan', not args.no_color)} {output_path}")


if __name__ == "__main__":
    main()
