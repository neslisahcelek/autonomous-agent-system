"""Security and integration tests for tools/mission-control/server.py."""

from __future__ import annotations

import http.client
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
MC_SERVER_PATH = REPO_ROOT / "tools" / "mission-control" / "server.py"


def _load_mc():
    spec = importlib.util.spec_from_file_location("_test_mc_server", str(MC_SERVER_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MC = _load_mc()


class TestMissionControlServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)
        (self.project / ".agent-state").mkdir()
        (self.project / ".autonomous-state").mkdir()

        # Synthetic token built dynamically to keep repo secret scanner clean
        self.fake_secret = "ghp_" + "MissionControlTestSecret1234567890"

        (self.project / ".agent-state" / "task_state.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "goal": "Pilot proje kurulumu",
                    "non_negotiable_constraints": ["Sifir harcama"],
                    "tasks": [
                        {
                            "id": "T-01",
                            "title": "Ilk dogrulama",
                            "status": "passed",
                            "attempts": 1,
                            "max_attempts": 3,
                            "last_verdict": "PASS",
                            "verification_cmd": "python -m unittest",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (self.project / ".agent-state" / "DECISIONS.md").write_text(
            "| Date | Decision ID | Topic | Decision | Rejected Alternatives & Rationale |\n"
            "| :--- | :--- | :--- | :--- | :--- |\n"
            "| 2026-11-23 | DEC-001 | Guard | Keep Zero-Spend | Paid APIs rejected |\n",
            encoding="utf-8",
        )
        (self.project / ".agent-state" / "PROGRESS.md").write_text(
            f"Note with leaked token {self.fake_secret}\n",
            encoding="utf-8",
        )
        (self.project / ".autonomous-state" / "audit.jsonl").write_text(
            json.dumps(
                {
                    "timestamp": "2026-11-23T12:00:00Z",
                    "toolName": "run_command",
                    "gitHeadSha": "abcdef1234",
                    "summary": f"echo {self.fake_secret}",
                    "exitStatus": "ok",
                    "error": "",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        self.httpd = MC.MissionControlServer(("127.0.0.1", 0), self.project)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def test_snapshot_returns_parsed_state_and_redacts_secrets(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request("GET", "/api/snapshot", headers={"Sec-Fetch-Site": "same-origin"})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        conn.close()

        self.assertEqual(resp.status, 200)
        self.assertNotIn(self.fake_secret, body)
        self.assertIn("[REDACTED:", body)
        data = json.loads(body)
        self.assertEqual(data["taskState"]["goal"], "Pilot proje kurulumu")
        self.assertEqual(len(data["decisions"]), 1)
        self.assertEqual(data["decisions"][0]["id"], "DEC-001")
        self.assertEqual(len(data["auditEntries"]), 1)

    def test_enforces_hardened_security_headers_and_read_only_methods(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request("GET", "/")
        resp = conn.getresponse()
        html = resp.read().decode("utf-8")
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()

        self.assertEqual(resp.status, 200)
        self.assertIn("Autonomous Mission Control", html)
        self.assertIn("require-trusted-types-for 'script'", headers.get("content-security-policy", ""))
        self.assertIn("frame-ancestors 'none'", headers.get("content-security-policy", ""))
        self.assertIn("img-src 'none'", headers.get("content-security-policy", ""))
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("cross-origin-resource-policy"), "same-origin")

        for method in ("POST", "PUT", "DELETE"):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
            conn.request(method, "/api/snapshot")
            mresp = conn.getresponse()
            mresp.read()
            conn.close()
            self.assertEqual(mresp.status, 405, f"Expected 405 for {method}")

    def test_blocks_dns_rebinding_host_and_cross_site_fetch_metadata(self) -> None:
        # 1. Forged Host header (DNS rebinding attempt)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.putrequest("GET", "/api/snapshot", skip_host=True)
        conn.putheader("Host", f"evil.example:{self.port}")
        conn.endheaders()
        resp_host = conn.getresponse()
        resp_host.read()
        conn.close()
        self.assertEqual(resp_host.status, 403)

        # 2. Cross-site Fetch Metadata on API endpoint
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request("GET", "/api/snapshot", headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors"})
        resp_site = conn.getresponse()
        resp_site.read()
        conn.close()
        self.assertEqual(resp_site.status, 403)

    def test_tailscale_allowed_host_accepts_explicit_host_and_rejects_wildcards(self) -> None:
        with self.assertRaises(ValueError):
            MC.normalize_allowed_hosts(["*.ts.net"])
        with self.assertRaises(ValueError):
            MC.normalize_allowed_hosts(["evil.com/path"])

        ts_server = MC.MissionControlServer(("127.0.0.1", 0), self.project, extra_allowed_hosts=["my-pc.tail1234.ts.net"])
        ts_thread = threading.Thread(target=ts_server.serve_forever, daemon=True)
        ts_thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", ts_server.server_port, timeout=3)
            conn.putrequest("GET", "/api/snapshot", skip_host=True)
            conn.putheader("Host", "my-pc.tail1234.ts.net")
            conn.putheader("Sec-Fetch-Site", "same-origin")
            conn.endheaders()
            resp_ok = conn.getresponse()
            resp_ok.read()
            conn.close()
            self.assertEqual(resp_ok.status, 200)

            conn2 = http.client.HTTPConnection("127.0.0.1", ts_server.server_port, timeout=3)
            conn2.putrequest("GET", "/api/snapshot", skip_host=True)
            conn2.putheader("Host", "other-pc.tail1234.ts.net")
            conn2.endheaders()
            resp_bad = conn2.getresponse()
            resp_bad.read()
            conn2.close()
            self.assertEqual(resp_bad.status, 403)
        finally:
            ts_server.shutdown()
            ts_server.server_close()
            ts_thread.join(timeout=2)

    def test_multi_project_tabs_agents_list_and_csrf_protected_kill_switch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp2:
            proj_b = Path(tmp2)
            registry = MC.resolve_project_registry([f"Alpha={self.project}", f"Beta={proj_b}"])
            ctrl_server = MC.MissionControlServer(
                ("127.0.0.1", 0),
                project_registry=registry,
                control_enabled=True,
            )
            ctrl_thread = threading.Thread(target=ctrl_server.serve_forever, daemon=True)
            ctrl_thread.start()
            try:
                # 1. Switch tabs between alpha and beta
                conn = http.client.HTTPConnection("127.0.0.1", ctrl_server.server_port, timeout=3)
                conn.request("GET", "/api/snapshot?project=beta", headers={"Sec-Fetch-Site": "same-origin"})
                r_beta = conn.getresponse()
                beta_data = json.loads(r_beta.read().decode("utf-8"))
                conn.close()
                self.assertEqual(r_beta.status, 200)
                self.assertEqual(beta_data["activeProjectId"], "beta")
                self.assertEqual(len(beta_data["projects"]), 2)
                self.assertTrue(beta_data["controlEnabled"])

                # 2. Unknown project rejected (prevents arbitrary filesystem probing)
                conn = http.client.HTTPConnection("127.0.0.1", ctrl_server.server_port, timeout=3)
                conn.request("GET", "/api/snapshot?project=../../etc", headers={"Sec-Fetch-Site": "same-origin"})
                r_unk = conn.getresponse()
                r_unk.read()
                conn.close()
                self.assertEqual(r_unk.status, 404)

                # 3. POST without custom header or with cross-site rejected (403)
                conn = http.client.HTTPConnection("127.0.0.1", ctrl_server.server_port, timeout=3)
                conn.request(
                    "POST",
                    "/api/emergency-stop",
                    body=json.dumps({"projectId": "alpha"}),
                    headers={"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"},
                )
                r_no_hdr = conn.getresponse()
                r_no_hdr.read()
                conn.close()
                self.assertEqual(r_no_hdr.status, 403)

                conn = http.client.HTTPConnection("127.0.0.1", ctrl_server.server_port, timeout=3)
                conn.request(
                    "POST",
                    "/api/emergency-stop",
                    body=json.dumps({"projectId": "alpha"}),
                    headers={
                        "Content-Type": "application/json",
                        "Sec-Fetch-Site": "cross-site",
                        "X-Mission-Control-Action": "1",
                    },
                )
                r_xsite = conn.getresponse()
                r_xsite.read()
                conn.close()
                self.assertEqual(r_xsite.status, 403)

                # 4. Valid same-origin Kill-Switch -> creates emergency_stop.flag
                conn = http.client.HTTPConnection("127.0.0.1", ctrl_server.server_port, timeout=3)
                conn.request(
                    "POST",
                    "/api/emergency-stop",
                    body=json.dumps({"projectId": "alpha", "reason": "Phone test stop"}),
                    headers={
                        "Content-Type": "application/json",
                        "Sec-Fetch-Site": "same-origin",
                        "X-Mission-Control-Action": "1",
                    },
                )
                r_stop = conn.getresponse()
                r_stop.read()
                conn.close()
                self.assertEqual(r_stop.status, 200)
                self.assertTrue((self.project / ".autonomous-state" / "emergency_stop.flag").is_file())

                # 5. Clear stop -> removes emergency_stop.flag
                conn = http.client.HTTPConnection("127.0.0.1", ctrl_server.server_port, timeout=3)
                conn.request(
                    "POST",
                    "/api/clear-stop",
                    body=json.dumps({"projectId": "alpha"}),
                    headers={
                        "Content-Type": "application/json",
                        "Sec-Fetch-Site": "same-origin",
                        "X-Mission-Control-Action": "1",
                    },
                )
                r_clear = conn.getresponse()
                r_clear.read()
                conn.close()
                self.assertEqual(r_clear.status, 200)
                self.assertFalse((self.project / ".autonomous-state" / "emergency_stop.flag").exists())
            finally:
                ctrl_server.shutdown()
                ctrl_server.server_close()
                ctrl_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
