from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SEVERITY_NAMES = {1: "low", 2: "medium", 3: "high", 4: "critical"}


def load_clients(directory=None):
    d = Path(directory) if directory else ROOT / "clients"
    clients = {}
    for p in sorted(d.glob("*.yml")):
        c = yaml.safe_load(p.read_text(encoding="utf-8"))
        clients[c["id"]] = c
    return clients


def client_for_agent(clients, agent_name):
    """Map a Wazuh agent name to a client using the agent name prefix convention."""
    name = (agent_name or "").lower()
    for c in clients.values():
        for prefix in c.get("agent_prefixes", []):
            if name.startswith(prefix.lower()):
                return c
    return None
