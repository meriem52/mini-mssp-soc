"""Optional: push a case to TheHive 5 (API v1). Untested against a live instance:
verify the payload with your TheHive version before relying on it."""
import requests

SEV_MAP = {1: 1, 2: 2, 3: 3, 4: 4}


def create_case(base_url, api_key, case):
    payload = {
        "title": f"[{case['client']}] {case['rule_desc']} on {case['agent']}",
        "description": case.get("summary", ""),
        "severity": SEV_MAP.get(case["severity"], 2),
        "tags": [case["client"], *case.get("mitre", [])],
    }
    r = requests.post(f"{base_url.rstrip('/')}/api/v1/case", json=payload,
                      headers={"Authorization": f"Bearer {api_key}"}, timeout=20)
    r.raise_for_status()
    return r.json()
