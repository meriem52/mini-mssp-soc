import json
import os
import tempfile
import unittest

from mssp import alerts as A
from mssp import config, kpi, report, dashboard, store
from mssp.process import process_alert

ROOT = config.ROOT
SAMPLE = ROOT / "samples" / "alerts_sample.ndjson"


class AlertTests(unittest.TestCase):
    def test_timestamp(self):
        dt = A.parse_timestamp("2026-11-20T09:00:12.100+0000")
        self.assertEqual((dt.hour, dt.minute), (9, 0))

    def test_severity_mapping_and_critical_asset_bump(self):
        client = {"critical_assets": ["ca-dc01"]}
        self.assertEqual(A.base_severity(5), 1)
        self.assertEqual(A.base_severity(8), 2)
        self.assertEqual(A.base_severity(12), 3)
        self.assertEqual(A.base_severity(14), 4)
        self.assertEqual(A.compute_severity(10, "ca-dc01", client), 4)
        self.assertEqual(A.compute_severity(10, "ca-x", client), 3)
        self.assertEqual(A.compute_severity(14, "ca-dc01", client), 4)  # capped

    def test_ioc_extraction_ignores_private_ips(self):
        alert = {"data": {"a": "10.0.0.5 and 93.184.216.34"}, "full_log": "hash " + "a" * 64}
        iocs = A.extract_iocs(alert)
        self.assertEqual(iocs["ips"], ["93.184.216.34"])
        self.assertEqual(iocs["hashes"], ["a" * 64])


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.clients = config.load_clients()
        self.conn = store.connect(":memory:")

    def run_sample(self):
        results = []
        for alert in A.read_alerts(SAMPLE):
            results.append(process_alert(self.conn, self.clients, alert, 7, True))
        return results

    def test_sample_pipeline(self):
        actions = [a for a, _ in self.run_sample()]
        self.assertEqual(actions.count("created"), 3)
        self.assertEqual(actions.count("merged"), 1)       # second RDP alert merged
        self.assertIn("skipped:below_threshold", actions)
        self.assertIn("skipped:unknown_agent", actions)
        cases = store.list_cases(self.conn)
        rdp = [c for c in cases if c["rule_id"] == "100103"][0]
        self.assertEqual(rdp["count"], 2)
        self.assertEqual(rdp["severity"], 4)               # level 10 on critical asset

    def test_client_mapping(self):
        self.assertEqual(config.client_for_agent(self.clients, "CB-web01")["id"], "client-b")
        self.assertIsNone(config.client_for_agent(self.clients, "zz-host"))


class KpiReportTests(unittest.TestCase):
    def setUp(self):
        self.clients = config.load_clients()
        self.conn = store.connect(":memory:")
        base = {"client": "client-a", "agent": "ca-pos01", "rule_id": "1", "rule_desc": "Test rule",
                "level": 10, "severity": 3, "mitre": ["T1059.001"], "iocs": {}, "enrichment": {}}
        self.c1 = store.add_case(self.conn, {**base, "alert_time": "2026-11-20T09:00:30+00:00",
                                             "created_at": "2026-11-20T09:00:31+00:00"})
        self.c2 = store.add_case(self.conn, {**base, "rule_id": "2", "alert_time": "2026-11-20T10:00:00+00:00",
                                             "created_at": "2026-11-20T10:00:01+00:00"})
        store.add_attack_start(self.conn, "S01", "client-a", "2026-11-20T09:00:00+00:00")
        store.close_case(self.conn, self.c1, "true_positive", "S01", "2026-11-20T09:20:30+00:00")
        store.close_case(self.conn, self.c2, "false_positive", None, "2026-11-20T12:00:01+00:00")

    def test_kpis(self):
        k = kpi.compute(self.conn, self.clients)
        a = k["clients"]["client-a"]
        self.assertEqual(a["closed"], 2)
        self.assertEqual(a["fp_rate"], 50.0)
        self.assertEqual(a["mttr_min"], 70.0)             # (20 + 120) / 2
        self.assertEqual(a["sla_breaches"], 1)            # 2h > 60 min SLA for severity 3
        self.assertEqual(k["scenarios"][0]["mttd_seconds"], 30.0)
        self.assertIn("client-a", kpi.to_markdown(k))

    def test_reports_and_dashboard(self):
        case = store.get_case(self.conn, self.c1)
        text = report.incident_report(case, self.clients["client-a"])
        self.assertIn("CASE-0001", text)
        self.assertIn("PowerShell", text)
        monthly = report.monthly_report(self.conn, self.clients, "client-a", "2026-11")
        self.assertIn("Cases opened: 2", monthly)
        html = dashboard.render(kpi.compute(self.conn, self.clients))
        self.assertIn("<table>", html)

    def test_file_db_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            conn = store.connect(os.path.join(d, "x.db"))
            store.add_attack_start(conn, "S09", "client-b")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM scenario_runs").fetchone()[0], 1)
            conn.close()


if __name__ == "__main__":
    unittest.main()
