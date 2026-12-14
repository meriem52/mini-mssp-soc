"""IOC enrichment with AbuseIPDB and VirusTotal. Never raises: errors are returned as data.
API keys come from the environment (ABUSEIPDB_KEY, VT_KEY); never commit them."""
import os

import requests


def abuseipdb(ip):
    key = os.getenv("ABUSEIPDB_KEY")
    if not key:
        return {"skipped": "ABUSEIPDB_KEY not set"}
    try:
        r = requests.get("https://api.abuseipdb.com/api/v2/check",
                         headers={"Key": key, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=15)
        r.raise_for_status()
        d = r.json()["data"]
        return {"abuse_confidence": d["abuseConfidenceScore"], "country": d.get("countryCode"),
                "total_reports": d["totalReports"]}
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}


def virustotal(kind, value):
    key = os.getenv("VT_KEY")
    if not key:
        return {"skipped": "VT_KEY not set"}
    path = "ip_addresses" if kind == "ip" else "files"
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/{path}/{value}",
                         headers={"x-apikey": key}, timeout=15)
        if r.status_code == 404:
            return {"verdict": "not found"}
        r.raise_for_status()
        s = r.json()["data"]["attributes"]["last_analysis_stats"]
        return {"malicious": s.get("malicious", 0), "suspicious": s.get("suspicious", 0)}
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}


def enrich(iocs, offline=False):
    if offline:
        return {}
    out = {}
    for ip in iocs.get("ips", []):
        out[ip] = {"abuseipdb": abuseipdb(ip), "virustotal": virustotal("ip", ip)}
    for h in iocs.get("hashes", []):
        out[h] = {"virustotal": virustotal("hash", h)}
    return out
