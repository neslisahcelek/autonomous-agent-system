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

    def test_projects_config_hot_reload_and_staging_media_range(self) -> None:
        with tempfile.TemporaryDirectory() as beta_dir_raw, tempfile.TemporaryDirectory() as cfg_dir_raw:
            beta_dir = Path(beta_dir_raw)
            (beta_dir / ".agent-state").mkdir()
            (beta_dir / ".autonomous-state").mkdir()

            sample_dir = self.project / "staging" / "pending_review" / "sample_01"
            sample_dir.mkdir(parents=True)
            mp4_bytes = b"0123456789ABCDEF" * 4
            (sample_dir / "final.mp4").write_bytes(mp4_bytes)
            (sample_dir / "preview_01.jpg").write_bytes(b"\xff\xd8\xff\xe0TESTJPG")
            (sample_dir / "staging_summary.json").write_text(
                json.dumps(
                    {
                        "title": "Pilot Sample",
                        "duration_sec": 42.5,
                        "size_bytes": len(mp4_bytes),
                        "total_cost_usd": 0.0,
                    }
                ),
                encoding="utf-8",
            )
            (sample_dir / "provenance.json").write_text(
                json.dumps(
                    {
                        "total_cost_usd": 0.0,
                        "requires_ai_disclosure": True,
                    }
                ),
                encoding="utf-8",
            )

            cfg_file = Path(cfg_dir_raw) / "projects.json"
            cfg_file.write_text(
                json.dumps({"projects": [{"id": "alpha", "name": "Alpha", "path": str(self.project)}]}),
                encoding="utf-8",
            )

            # 1. Staging media disabled by default -> 403 on /media/
            ro_registry = MC.resolve_project_registry(config_path=str(cfg_file))
            ro_server = MC.MissionControlServer(
                ("127.0.0.1", 0),
                project_registry=ro_registry,
                projects_config_path=str(cfg_file),
                staging_media_enabled=False,
            )
            ro_thread = threading.Thread(target=ro_server.serve_forever, daemon=True)
            ro_thread.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", ro_server.server_port, timeout=3)
                conn.request("GET", "/media/alpha/sample_01/final.mp4")
                r_forbidden = conn.getresponse()
                r_forbidden.read()
                conn.close()
                self.assertEqual(r_forbidden.status, 403)
            finally:
                ro_server.shutdown()
                ro_server.server_close()
                ro_thread.join(timeout=2)

            # 2. Enabled staging media + hot-reload of --projects-config
            cfg_registry = MC.resolve_project_registry(config_path=str(cfg_file))
            srv = MC.MissionControlServer(
                ("127.0.0.1", 0),
                project_registry=cfg_registry,
                projects_config_path=str(cfg_file),
                staging_media_enabled=True,
            )
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            try:
                # Initially only Alpha
                conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
                conn.request("GET", "/api/snapshot")
                snap1 = json.loads(conn.getresponse().read().decode("utf-8"))
                conn.close()
                self.assertEqual([p["id"] for p in snap1["projects"]], ["alpha"])
                self.assertTrue(snap1["stagingMediaEnabled"])
                self.assertEqual(len(snap1["stagingItems"]), 1)
                self.assertEqual(snap1["stagingItems"][0]["title"], "Pilot Sample")
                self.assertEqual(
                    snap1["stagingItems"][0]["videoUrl"],
                    "/media/alpha/sample_01/final.mp4",
                )

                # Update projects.json with Beta and verify hot-reload without restart
                import os
                import time

                cfg_file.write_text(
                    json.dumps(
                        {
                            "projects": [
                                {"id": "alpha", "name": "Alpha", "path": str(self.project)},
                                {"id": "beta", "name": "Beta", "path": str(beta_dir)},
                            ]
                        }
                    ),
                    encoding="utf-8",
                )
                future_ts = time.time() + 5
                os.utime(cfg_file, (future_ts, future_ts))

                conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
                conn.request("GET", "/api/snapshot?project=beta")
                snap2 = json.loads(conn.getresponse().read().decode("utf-8"))
                conn.close()
                self.assertEqual([p["id"] for p in snap2["projects"]], ["alpha", "beta"])
                self.assertEqual(snap2["activeProjectId"], "beta")

                # Full GET /media/ -> 200
                conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
                conn.request("GET", "/media/alpha/sample_01/final.mp4")
                r_full = conn.getresponse()
                body_full = r_full.read()
                conn.close()
                self.assertEqual(r_full.status, 200)
                self.assertEqual(body_full, mp4_bytes)

                # Range GET /media/ -> 206 Partial Content
                conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
                conn.request("GET", "/media/alpha/sample_01/final.mp4", headers={"Range": "bytes=0-15"})
                r_range = conn.getresponse()
                body_range = r_range.read()
                conn.close()
                self.assertEqual(r_range.status, 206)
                self.assertEqual(body_range, mp4_bytes[:16])
                self.assertEqual(r_range.getheader("Content-Range"), f"bytes 0-15/{len(mp4_bytes)}")

                # Traversal & non-media files rejected with 404
                for bad_url in (
                    "/media/alpha/sample_01/provenance.json",
                    "/media/alpha/../../.agent-state/task_state.json",
                ):
                    conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
                    conn.request("GET", bad_url)
                    r_bad = conn.getresponse()
                    r_bad.read()
                    conn.close()
                    self.assertEqual(r_bad.status, 404)
            finally:
                srv.shutdown()
                srv.server_close()
                srv_thread.join(timeout=2)

            # 3. Staging approval endpoint (POST /api/staging/approve)
            pub_srv = MC.MissionControlServer(
                ("127.0.0.1", 0),
                project_registry=MC.resolve_project_registry(config_path=str(cfg_file)),
                projects_config_path=str(cfg_file),
                control_enabled=True,
                staging_media_enabled=True,
            )
            pub_thread = threading.Thread(target=pub_srv.serve_forever, daemon=True)
            pub_thread.start()
            try:
                # Reject path traversal itemId -> 400
                conn = http.client.HTTPConnection("127.0.0.1", pub_srv.server_port, timeout=3)
                conn.request(
                    "POST",
                    "/api/staging/approve",
                    body=json.dumps({"projectId": "alpha", "itemId": "../evil", "platforms": ["youtube"]}),
                    headers={
                        "Content-Type": "application/json",
                        "Sec-Fetch-Site": "same-origin",
                        "X-Mission-Control-Action": "1",
                    },
                )
                r_bad_item = conn.getresponse()
                r_bad_item.read()
                conn.close()
                self.assertEqual(r_bad_item.status, 400)

                # Valid approval -> 200 and writes staging/approved_queue/sample_01.json
                conn = http.client.HTTPConnection("127.0.0.1", pub_srv.server_port, timeout=3)
                conn.request(
                    "POST",
                    "/api/staging/approve",
                    body=json.dumps(
                        {
                            "projectId": "alpha",
                            "itemId": "sample_01",
                            "platforms": ["youtube", "tiktok"],
                            "dryRun": True,
                        }
                    ),
                    headers={
                        "Content-Type": "application/json",
                        "Sec-Fetch-Site": "same-origin",
                        "X-Mission-Control-Action": "1",
                    },
                )
                r_ok = conn.getresponse()
                r_ok.read()
                conn.close()
                self.assertEqual(r_ok.status, 200)
                ticket_path = self.project / "staging" / "approved_queue" / "sample_01.json"
                self.assertTrue(ticket_path.is_file())

                # Snapshot reflects queued=True
                conn = http.client.HTTPConnection("127.0.0.1", pub_srv.server_port, timeout=3)
                conn.request("GET", "/api/snapshot?project=alpha")
                snap_q = json.loads(conn.getresponse().read().decode("utf-8"))
                conn.close()
                self.assertTrue(snap_q["stagingItems"][0]["queued"])
            finally:
                pub_srv.shutdown()
                pub_srv.server_close()
                pub_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
