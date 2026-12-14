"""SQLite case store."""
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client TEXT, agent TEXT, rule_id TEXT, rule_desc TEXT,
  level INTEGER, severity INTEGER, mitre TEXT, iocs TEXT, enrichment TEXT,
  alert_time TEXT, last_seen TEXT, created_at TEXT,
  status TEXT DEFAULT 'open', verdict TEXT, closed_at TEXT,
  scenario_id TEXT, count INTEGER DEFAULT 1, summary TEXT
);
CREATE TABLE IF NOT EXISTS scenario_runs (
  scenario_id TEXT, client TEXT, attack_start TEXT
);
"""


def utcnow():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat()


def connect(path):
    if path != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def find_open_duplicate(conn, client, agent, rule_id, alert_time, window_s=600):
    row = conn.execute(
        "SELECT * FROM cases WHERE status='open' AND client=? AND agent=? AND rule_id=? "
        "ORDER BY id DESC LIMIT 1", (client, agent, rule_id)).fetchone()
    if not row:
        return None
    delta = abs((datetime.fromisoformat(alert_time) - datetime.fromisoformat(row["last_seen"])).total_seconds())
    return row["id"] if delta <= window_s else None


def add_case(conn, c):
    created = c.get("created_at") or iso(utcnow())
    cur = conn.execute(
        "INSERT INTO cases (client, agent, rule_id, rule_desc, level, severity, mitre, iocs, enrichment,"
        " alert_time, last_seen, created_at, summary) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (c["client"], c["agent"], c["rule_id"], c["rule_desc"], c["level"], c["severity"],
         json.dumps(c.get("mitre", [])), json.dumps(c.get("iocs", {})),
         json.dumps(c.get("enrichment", {})), c["alert_time"], c["alert_time"], created,
         c.get("summary", "")))
    conn.commit()
    return cur.lastrowid


def bump_case(conn, case_id, alert_time):
    conn.execute("UPDATE cases SET count = count + 1, last_seen = ? WHERE id = ?", (alert_time, case_id))
    conn.commit()


def get_case(conn, case_id):
    return conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()


def list_cases(conn, status=None, client=None):
    q, args = "SELECT * FROM cases WHERE 1=1", []
    if status:
        q += " AND status = ?"
        args.append(status)
    if client:
        q += " AND client = ?"
        args.append(client)
    return conn.execute(q + " ORDER BY id", args).fetchall()


def close_case(conn, case_id, verdict, scenario=None, closed_at=None):
    conn.execute("UPDATE cases SET status='closed', verdict=?, closed_at=?, "
                 "scenario_id=COALESCE(?, scenario_id) WHERE id=?",
                 (verdict, closed_at or iso(utcnow()), scenario, case_id))
    conn.commit()


def link_scenario(conn, case_id, scenario):
    conn.execute("UPDATE cases SET scenario_id=? WHERE id=?", (scenario, case_id))
    conn.commit()


def add_attack_start(conn, scenario_id, client, attack_start=None):
    conn.execute("INSERT INTO scenario_runs VALUES (?,?,?)",
                 (scenario_id, client, attack_start or iso(utcnow())))
    conn.commit()
