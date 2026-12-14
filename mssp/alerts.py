"""Parsing of Wazuh alerts (alerts.json, one JSON object per line)."""
import ipaddress
import json
import re
from datetime import datetime, timezone

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{32})\b")


def parse_timestamp(ts):
    """Wazuh format: 2026-11-28T10:15:30.123+0000"""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(ts, fmt).astimezone(timezone.utc)
        except ValueError:
            continue
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


def base_severity(level):
    """Wazuh rule level (0-15) -> severity 1..4."""
    level = int(level)
    if level >= 13:
        return 4
    if level >= 10:
        return 3
    if level >= 7:
        return 2
    return 1


def compute_severity(level, agent_name, client):
    sev = base_severity(level)
    if agent_name and agent_name.lower() in [a.lower() for a in client.get("critical_assets", [])]:
        sev += 1
    return min(sev, 4)


def extract_iocs(alert):
    """Public IPv4 addresses and file hashes found in the alert data and full log."""
    blob = json.dumps(alert.get("data", {})) + " " + str(alert.get("full_log", ""))
    ips = []
    for m in IPV4.findall(blob):
        try:
            if ipaddress.ip_address(m).is_global and m not in ips:
                ips.append(m)
        except ValueError:
            continue
    hashes = []
    for h in HASH.findall(blob):
        h = h.lower()
        if h not in hashes:
            hashes.append(h)
    return {"ips": ips, "hashes": hashes}


def read_alerts(path):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue
