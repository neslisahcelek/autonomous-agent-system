"""Security and integration tests for tools/mission-control/server.py."""

from __future__ import annotations

import http.client
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock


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

            # 3. Staging approval endpoint (POST /api/staging/approve) requires studio_enabled=True
            pub_srv = MC.MissionControlServer(
                ("127.0.0.1", 0),
                project_registry=MC.resolve_project_registry(config_path=str(cfg_file)),
                projects_config_path=str(cfg_file),
                control_enabled=True,
                staging_media_enabled=True,
                studio_enabled=True,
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

    def test_runtime_telemetry_extracts_focus_steps_tasks_subagents_and_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as beta_dir_raw, tempfile.TemporaryDirectory() as brain_dir_raw:
            beta_dir = Path(beta_dir_raw)
            brain_dir = Path(brain_dir_raw)
            parent_id = "11111111-2222-3333-4444-555555555555"
            sub_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

            parent_dir = brain_dir / parent_id
            (parent_dir / ".system_generated" / "logs").mkdir(parents=True)
            (parent_dir / ".system_generated" / "tasks").mkdir(parents=True)
            (parent_dir / ".system_generated" / "subagents").mkdir(parents=True)

            (parent_dir / ".system_generated" / "tasks" / "task-12.log").write_text(
                f"Rendering frame 42\nTOKEN={self.fake_secret}\nDone stage 1\n",
                encoding="utf-8",
            )
            (parent_dir / ".system_generated" / "subagents" / f"{sub_id}.json").write_text(
                json.dumps(
                    {
                        "conversationId": sub_id,
                        "subagentDescriptor": {"typeName": "browser", "role": "Mobile UI Verifier"},
                        "state": "SUBAGENT_STATE_ALIVE",
                        "spawnStepIndex": 5,
                        "workspaceUris": [self.project.as_uri()],
                    }
                ),
                encoding="utf-8",
            )

            now_iso = MC.COMMON.utc_now_iso()
            transcript_lines = [
                {
                    "step_index": 0,
                    "type": "USER_INPUT",
                    "status": "DONE",
                    "created_at": now_iso,
                    "content": f"<USER_REQUEST>\nFix build in {self.project} with {self.fake_secret}\n</USER_REQUEST>",
                },
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "created_at": now_iso,
                    "model": "gemini-4-hydrogen-xhigh",
                    "content": "Updating render pipeline and launching verification.",
                    "tool_calls": [
                        {"name": "update_focus", "args": {"focus": json.dumps("Rendering video pipeline")}},
                        {
                            "name": "update_steps",
                            "args": {
                                "steps": json.dumps(
                                    [
                                        {"title": "Patch config", "status": "done"},
                                        {"title": "Render output", "status": "in_progress"},
                                    ]
                                )
                            },
                        },
                        {
                            "name": "edit_file",
                            "args": {"Path": json.dumps(str(self.project / "pipeline" / "build.py"))},
                        },
                    ],
                },
                {
                    "step_index": 2,
                    "type": "GENERIC",
                    "status": "RUNNING",
                    "created_at": now_iso,
                    "content": (
                        f"Tool is running as a background task with task id: {parent_id}/task-12\n"
                        f"Task Description: python build.py --token {self.fake_secret}\n"
                        "Task logs are available at: task-12.log\n"
                    ),
                },
            ]
            (parent_dir / ".system_generated" / "logs" / "transcript.jsonl").write_text(
                "\n".join(json.dumps(line) for line in transcript_lines) + "\n",
                encoding="utf-8",
            )

            sub_dir = brain_dir / sub_id
            (sub_dir / ".system_generated" / "logs").mkdir(parents=True)
            sub_lines = [
                {
                    "step_index": 0,
                    "type": "SYSTEM_MESSAGE",
                    "status": "DONE",
                    "created_at": now_iso,
                    "content": "Subagent started",
                },
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "created_at": now_iso,
                    "model": "gemini-4-neon-medium",
                    "content": "Inspecting mobile layout.",
                    "tool_calls": [
                        {"name": "update_focus", "args": {"focus": json.dumps("Checking mobile card CSS")}},
                    ],
                },
            ]
            (sub_dir / ".system_generated" / "logs" / "transcript.jsonl").write_text(
                "\n".join(json.dumps(line) for line in sub_lines) + "\n",
                encoding="utf-8",
            )

            registry = MC.resolve_project_registry([f"Alpha={self.project}", f"Beta={beta_dir}"])
            rt_srv = MC.MissionControlServer(
                ("127.0.0.1", 0),
                project_registry=registry,
                brain_dir=brain_dir,
            )
            rt_thread = threading.Thread(target=rt_srv.serve_forever, daemon=True)
            rt_thread.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", rt_srv.server_port, timeout=3)
                conn.request("GET", "/api/snapshot?project=alpha")
                raw_alpha = conn.getresponse().read().decode("utf-8")
                conn.close()
                self.assertNotIn(self.fake_secret, raw_alpha)
                snap_alpha = json.loads(raw_alpha)

                self.assertTrue(snap_alpha["runtimeTelemetryEnabled"])
                self.assertEqual(len(snap_alpha["agents"]), 1)
                ag = snap_alpha["agents"][0]
                self.assertEqual(ag["conversationId"], parent_id)
                self.assertEqual(ag["status"], "active")
                self.assertEqual(ag["currentFocus"], "Rendering video pipeline")
                self.assertEqual(len(ag["steps"]), 2)
                self.assertEqual(ag["steps"][1]["status"], "in_progress")
                self.assertEqual(len(ag["activeTasks"]), 1)
                self.assertEqual(ag["activeTasks"][0]["taskId"], "task-12")
                self.assertIn("[REDACTED:", ag["activeTasks"][0]["logTail"])
                self.assertEqual(len(ag["subagents"]), 1)
                self.assertEqual(ag["subagents"][0]["role"], "Mobile UI Verifier")
                self.assertEqual(ag["subagents"][0]["currentFocus"], "Checking mobile card CSS")

                # Switching to Beta tab shows Alpha's active agent in otherActiveAgents
                conn = http.client.HTTPConnection("127.0.0.1", rt_srv.server_port, timeout=3)
                conn.request("GET", "/api/snapshot?project=beta")
                snap_beta = json.loads(conn.getresponse().read().decode("utf-8"))
                conn.close()
                self.assertEqual(len(snap_beta["agents"]), 0)
                self.assertEqual(len(snap_beta["otherActiveAgents"]), 1)
                self.assertEqual(snap_beta["otherActiveAgents"][0]["matchedProjectId"], "alpha")
                self.assertEqual(snap_beta["otherActiveAgents"][0]["matchedProjectName"], "Alpha")
            finally:
                rt_srv.shutdown()
                rt_srv.server_close()
                rt_thread.join(timeout=2)

    def test_papercuts_are_surfaced_and_secret_redacted(self) -> None:
        pc_path = self.project / ".agent-state" / "papercuts.jsonl"
        pc_path.write_text(
            json.dumps(
                {
                    "timestamp": "2026-11-25T10:00:00Z",
                    "skill": "autonomous-task-loop",
                    "symptom": f"Flag mismatch with token {self.fake_secret}",
                    "tried": "python script.py --old-flag",
                    "expected": "Flag accepted",
                    "actual": "Exited 2",
                    "suggested_fix": "Use --new-flag in skill doc",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request("GET", "/api/snapshot", headers={"Sec-Fetch-Site": "same-origin"})
        raw = conn.getresponse().read().decode("utf-8")
        conn.close()

        self.assertNotIn(self.fake_secret, raw)
        data = json.loads(raw)
        self.assertEqual(len(data["papercuts"]), 1)
        self.assertEqual(data["papercuts"][0]["skill"], "autonomous-task-loop")
        self.assertIn("[REDACTED:", data["papercuts"][0]["symptom"])

    def _setup_studio_project(self) -> Path:
        (self.project / "pipeline").mkdir(exist_ok=True)
        (self.project / "pipeline" / "build_progression_episode.py").write_text("# stub builder\n", encoding="utf-8")
        (self.project / "scripts").mkdir(exist_ok=True)
        (self.project / "scripts" / "vp01_demo.json").write_text(
            json.dumps({"title": "Demo Episode", "scenes": [{"id": "s1"}]}),
            encoding="utf-8",
        )
        (self.project / ".venv-clone" / "Scripts").mkdir(parents=True, exist_ok=True)
        (self.project / ".venv-clone" / "Scripts" / "python.exe").write_bytes(b"stub")
        return self.project

    def test_studio_snapshot_discovery_and_non_studio_hiding(self) -> None:
        # Non-studio project hides studio section even when studio_enabled=True
        st_srv = MC.MissionControlServer(("127.0.0.1", 0), self.project, studio_enabled=True)
        st_thread = threading.Thread(target=st_srv.serve_forever, daemon=True)
        st_thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", st_srv.server_port, timeout=3)
            conn.request("GET", "/api/snapshot", headers={"Sec-Fetch-Site": "same-origin"})
            non_studio = json.loads(conn.getresponse().read().decode("utf-8"))
            conn.close()
            self.assertFalse(non_studio["studio"]["available"])

            # Studio project exposes scripts + venvClone status when studio_enabled=True
            self._setup_studio_project()
            conn = http.client.HTTPConnection("127.0.0.1", st_srv.server_port, timeout=3)
            conn.request("GET", "/api/snapshot", headers={"Sec-Fetch-Site": "same-origin"})
            studio_snap = json.loads(conn.getresponse().read().decode("utf-8"))
            conn.close()
            self.assertTrue(studio_snap["studio"]["available"])
            self.assertEqual(len(studio_snap["studio"]["scripts"]), 1)
            self.assertEqual(studio_snap["studio"]["scripts"][0]["id"], "vp01_demo.json")
            self.assertEqual(studio_snap["studio"]["scripts"][0]["sceneCount"], 1)
            self.assertTrue(studio_snap["studio"]["voiceClone"]["venvReady"])
        finally:
            st_srv.shutdown()
            st_srv.server_close()
            st_thread.join(timeout=2)

    def test_control_enabled_without_studio_rejects_studio_and_staging_mutations(self) -> None:
        self._setup_studio_project()
        ctl_only_srv = MC.MissionControlServer(
            ("127.0.0.1", 0),
            self.project,
            control_enabled=True,
            studio_enabled=False,
        )
        ctl_only_thread = threading.Thread(target=ctl_only_srv.serve_forever, daemon=True)
        ctl_only_thread.start()
        try:
            # Emergency stop works when control_enabled=True
            conn = http.client.HTTPConnection("127.0.0.1", ctl_only_srv.server_port, timeout=3)
            conn.request(
                "POST",
                "/api/emergency-stop",
                body=json.dumps({"projectId": ctl_only_srv.default_project_id, "reason": "Test"}),
                headers={
                    "Content-Type": "application/json",
                    "X-Mission-Control-Action": "1",
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            r_stop = conn.getresponse()
            r_stop.read()
            conn.close()
            self.assertEqual(r_stop.status, 200)

            # Studio and staging mutations are rejected with 405 when studio_enabled=False
            for route in (
                "/api/studio/upload-voice?filename=voice.m4a",
                "/api/studio/save-hf-token",
                "/api/studio/generate",
                "/api/staging/approve",
            ):
                conn = http.client.HTTPConnection("127.0.0.1", ctl_only_srv.server_port, timeout=3)
                conn.request(
                    "POST",
                    route,
                    body=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "X-Mission-Control-Action": "1",
                        "Sec-Fetch-Site": "same-origin",
                    },
                )
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 405, f"Expected 405 for {route} when studio_enabled=False")
        finally:
            MC.COMMON.clear_emergency_stop(self.project)
            ctl_only_srv.shutdown()
            ctl_only_srv.server_close()
            ctl_only_thread.join(timeout=2)

    def test_studio_upload_voice_valid_and_security_guards(self) -> None:
        self._setup_studio_project()

        # 1. Read-only server rejects upload with 405
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request(
            "POST",
            "/api/studio/upload-voice?filename=voice.m4a",
            body=b"RIFF_AUDIO_BYTES",
            headers={
                "Content-Type": "audio/mp4",
                "X-Mission-Control-Action": "1",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        r_ro = conn.getresponse()
        r_ro.read()
        conn.close()
        self.assertEqual(r_ro.status, 405)

        ctl_srv = MC.MissionControlServer(("127.0.0.1", 0), self.project, control_enabled=True, studio_enabled=True)
        ctl_thread = threading.Thread(target=ctl_srv.serve_forever, daemon=True)
        ctl_thread.start()
        try:
            # 2. Missing CSRF header -> 403
            conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
            conn.request(
                "POST",
                "/api/studio/upload-voice?filename=voice.m4a",
                body=b"AUDIO",
                headers={"Content-Type": "audio/mp4", "Sec-Fetch-Site": "same-origin"},
            )
            r_csrf = conn.getresponse()
            r_csrf.read()
            conn.close()
            self.assertEqual(r_csrf.status, 403)

            # 3. Bad Content-Type -> 415
            conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
            conn.request(
                "POST",
                "/api/studio/upload-voice?filename=voice.m4a",
                body=b"AUDIO",
                headers={
                    "Content-Type": "text/plain",
                    "X-Mission-Control-Action": "1",
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            r_ctype = conn.getresponse()
            r_ctype.read()
            conn.close()
            self.assertEqual(r_ctype.status, 415)

            # 4. Path traversal / bad extension -> 400
            for bad_name in ("../evil.wav", "payload.exe"):
                conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
                conn.request(
                    "POST",
                    f"/api/studio/upload-voice?filename={bad_name}",
                    body=b"AUDIO",
                    headers={
                        "Content-Type": "application/octet-stream",
                        "X-Mission-Control-Action": "1",
                        "Sec-Fetch-Site": "same-origin",
                    },
                )
                r_bad = conn.getresponse()
                r_bad.read()
                conn.close()
                self.assertEqual(r_bad.status, 400, f"Expected 400 for {bad_name}")

            # 5. Valid upload -> 200 and appears in snapshot
            payload = b"FAKE_M4A_DATA_12345"
            conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
            conn.request(
                "POST",
                "/api/studio/upload-voice?filename=My%20Voice.m4a",
                body=payload,
                headers={
                    "Content-Type": "audio/mp4",
                    "X-Mission-Control-Action": "1",
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            r_ok = conn.getresponse()
            ok_body = json.loads(r_ok.read().decode("utf-8"))
            conn.close()
            self.assertEqual(r_ok.status, 200)
            self.assertEqual(ok_body["filename"], "My_Voice.m4a")
            saved_file = self.project / "assets" / "voice_samples" / "My_Voice.m4a"
            self.assertTrue(saved_file.is_file())
            self.assertEqual(saved_file.read_bytes(), payload)

            conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
            conn.request("GET", "/api/snapshot", headers={"Sec-Fetch-Site": "same-origin"})
            snap = json.loads(conn.getresponse().read().decode("utf-8"))
            conn.close()
            self.assertEqual(len(snap["studio"]["voiceSamples"]), 1)
            self.assertEqual(snap["studio"]["voiceSamples"][0]["name"], "My_Voice.m4a")
        finally:
            ctl_srv.shutdown()
            ctl_srv.server_close()
            ctl_thread.join(timeout=2)

    def test_studio_save_hf_token_preserves_env_and_never_leaks(self) -> None:
        self._setup_studio_project()
        (self.project / ".env").write_text("KEEP_VAR=hello_world\nHF_TOKEN=\n", encoding="utf-8")
        synthetic_hf = "hf_" + "TestPlaceholderToken12345678"

        ctl_srv = MC.MissionControlServer(("127.0.0.1", 0), self.project, control_enabled=True, studio_enabled=True)
        ctl_thread = threading.Thread(target=ctl_srv.serve_forever, daemon=True)
        ctl_thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
            conn.request(
                "POST",
                "/api/studio/save-hf-token",
                body=json.dumps({"token": synthetic_hf}),
                headers={
                    "Content-Type": "application/json",
                    "X-Mission-Control-Action": "1",
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            resp = conn.getresponse()
            raw_resp = resp.read().decode("utf-8")
            conn.close()
            self.assertEqual(resp.status, 200)
            self.assertNotIn(synthetic_hf, raw_resp)
            self.assertTrue(json.loads(raw_resp)["hfTokenSet"])

            env_text = (self.project / ".env").read_text(encoding="utf-8")
            self.assertIn("KEEP_VAR=hello_world", env_text)
            self.assertIn(f"HF_TOKEN={synthetic_hf}", env_text)

            conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
            conn.request("GET", "/api/snapshot", headers={"Sec-Fetch-Site": "same-origin"})
            raw_snap = conn.getresponse().read().decode("utf-8")
            conn.close()
            self.assertNotIn(synthetic_hf, raw_snap)
            self.assertTrue(json.loads(raw_snap)["studio"]["voiceClone"]["hfTokenSet"])
        finally:
            ctl_srv.shutdown()
            ctl_srv.server_close()
            ctl_thread.join(timeout=2)

    def test_studio_generate_validation_and_emergency_stop_conflict(self) -> None:
        self._setup_studio_project()
        (self.project / "assets" / "voice_samples").mkdir(parents=True, exist_ok=True)
        (self.project / "assets" / "voice_samples" / "host.wav").write_bytes(b"RIFF")

        ctl_srv = MC.MissionControlServer(("127.0.0.1", 0), self.project, control_enabled=True, studio_enabled=True)
        ctl_thread = threading.Thread(target=ctl_srv.serve_forever, daemon=True)
        ctl_thread.start()
        try:
            # 1. Path traversal in script -> 400
            conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
            conn.request(
                "POST",
                "/api/studio/generate",
                body=json.dumps({"script": "../secret.json", "formats": "16:9"}),
                headers={
                    "Content-Type": "application/json",
                    "X-Mission-Control-Action": "1",
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            r_bad = conn.getresponse()
            r_bad.read()
            conn.close()
            self.assertEqual(r_bad.status, 400)

            # 2. Active emergency stop -> 409
            MC.COMMON.write_emergency_stop(self.project, reason="Paused")
            conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
            conn.request(
                "POST",
                "/api/studio/generate",
                body=json.dumps({"script": "vp01_demo.json", "voiceSample": "host.wav", "formats": "16:9"}),
                headers={
                    "Content-Type": "application/json",
                    "X-Mission-Control-Action": "1",
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            r_stop = conn.getresponse()
            r_stop.read()
            conn.close()
            self.assertEqual(r_stop.status, 409)
            MC.COMMON.clear_emergency_stop(self.project)

            # 3. Valid start with mocked runner thread -> 202 Accepted
            def _fake_runner(srv, pid, root, cmd):
                srv.append_studio_job_log(pid, "V3_STAGED_SUCCESS: fake.mp4")
                srv.finish_studio_job(pid, 0)

            with mock.patch.object(MC, "_run_studio_job_thread", side_effect=_fake_runner):
                conn = http.client.HTTPConnection("127.0.0.1", ctl_srv.server_port, timeout=3)
                conn.request(
                    "POST",
                    "/api/studio/generate",
                    body=json.dumps({"script": "vp01_demo.json", "voiceSample": "host.wav", "formats": "16:9"}),
                    headers={
                        "Content-Type": "application/json",
                        "X-Mission-Control-Action": "1",
                        "Sec-Fetch-Site": "same-origin",
                    },
                )
                r_ok = conn.getresponse()
                body_ok = json.loads(r_ok.read().decode("utf-8"))
                conn.close()
                self.assertEqual(r_ok.status, 202)
                self.assertTrue(body_ok["ok"])
        finally:
            ctl_srv.shutdown()
            ctl_srv.server_close()
            ctl_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
