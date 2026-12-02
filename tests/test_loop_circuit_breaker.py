"""Unit tests for loop_circuit_breaker.py and post_tool_audit.py.

Covers RT-05, RT-06 (6-dimensional breaker + safe Stop hook), RT-07 (audit secret
redaction), RT-09 (Git HEAD verification evidence), and RT-10 (idempotency replay).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import time
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
HOOKS_DIR = REPO_ROOT / "plugins" / "autonomous-core" / "hooks"
POLICY_PATH = HOOKS_DIR / "policy.json"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AUDIT = _load_mod("_test_post_tool_audit", HOOKS_DIR / "post_tool_audit.py")
BREAKER = _load_mod("_test_loop_circuit_breaker", HOOKS_DIR / "loop_circuit_breaker.py")
POLICY = BREAKER.COMMON.load_policy(POLICY_PATH)


def _init_fake_git(workspace: Path, sha: str = "1111111111111111111111111111111111111111") -> None:
    git_dir = workspace / ".git"
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git_dir / "refs" / "heads" / "main").write_text(sha + "\n", encoding="utf-8")


class TestPreInvocationCircuitBreaker(unittest.TestCase):
    """RT-06: 6-dimensional circuit breaker trips & fail-closed corrupt state."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name)
        _init_fake_git(self.ws)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_invocation_cap_terminates(self) -> None:
        payload = {
            "conversationId": "c1",
            "invocationNum": 26,
            "workspacePaths": [str(self.ws)],
        }
        res = BREAKER.handle_pre_invocation(payload, POLICY)
        self.assertEqual(res["terminationBehavior"], "terminate")

    def test_normalized_error_hash_trips_even_with_varying_timestamps_and_hex(self) -> None:
        errors = [
            "2026-11-23T10:00:01Z ERROR at 0x7ff001 line 42 pid=1001: AssertionError boom",
            "2026-11-23T10:00:05Z ERROR at 0x7ff999 line 87 pid=2044: AssertionError boom",
            "2026-11-23T10:00:09Z ERROR at 0x7ffabc line 91 pid=3099: AssertionError boom",
        ]
        for idx, err in enumerate(errors, start=1):
            AUDIT.process_post_tool(
                {
                    "conversationId": "c-norm",
                    "stepIdx": idx,
                    "workspacePaths": [str(self.ws)],
                    "toolCall": {"id": f"t{idx}", "name": "run_command", "args": {"CommandLine": "pytest"}},
                    "error": err,
                },
                POLICY,
            )
        res = BREAKER.handle_pre_invocation(
            {"conversationId": "c-norm", "invocationNum": 4, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res["terminationBehavior"], "terminate")
        msg = res["injectSteps"][0]["errorMessage"]["userMessage"]
        self.assertIn("Normalized error signature", msg)

    def test_velocity_and_wall_clock_caps_trip(self) -> None:
        state_dir = self.ws / ".autonomous-state"
        state_dir.mkdir(parents=True)
        now = time.time()
        # Velocity cap > 40/min
        (state_dir / "loop_state.json").write_text(
            json.dumps(
                {
                    "conversationId": "c-vel",
                    "startedAt": now - 10,
                    "recentCallTimestamps": [now - 1] * 45,
                }
            ),
            encoding="utf-8",
        )
        res_vel = BREAKER.handle_pre_invocation(
            {"conversationId": "c-vel", "invocationNum": 2, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_vel["terminationBehavior"], "terminate")

        # Wall-clock TTL > 1800s
        (state_dir / "loop_state.json").write_text(
            json.dumps({"conversationId": "c-ttl", "startedAt": now - 3600, "recentCallTimestamps": []}),
            encoding="utf-8",
        )
        res_ttl = BREAKER.handle_pre_invocation(
            {"conversationId": "c-ttl", "invocationNum": 2, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_ttl["terminationBehavior"], "terminate")

    def test_corrupt_state_json_fails_closed(self) -> None:
        state_dir = self.ws / ".autonomous-state"
        state_dir.mkdir(parents=True)
        (state_dir / "loop_state.json").write_text("{corrupt", encoding="utf-8")
        res = BREAKER.handle_pre_invocation(
            {"conversationId": "c-bad", "invocationNum": 1, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res["terminationBehavior"], "terminate")


class TestSafeStopHook(unittest.TestCase):
    """RT-06 & RT-09: Safe Stop defaults, recursion guards, user cancel, HEAD verification."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name)
        _init_fake_git(self.ws)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_defaults_to_stop_and_respects_recursion_and_cancel_guards(self) -> None:
        # 1. Default without loop_control.json
        res_default = BREAKER.handle_stop(
            {"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "continuationActive": False, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_default["decision"], "stop")

        # Enable opt-in loop_control.json
        state_dir = self.ws / ".autonomous-state"
        state_dir.mkdir(parents=True)
        (state_dir / "loop_control.json").write_text(
            json.dumps({"autonomousContinuationEnabled": True, "requireVerificationAtHead": True}),
            encoding="utf-8",
        )

        # 2. continuationActive=True MUST stop (prevents infinite Stop loop)
        res_rec = BREAKER.handle_stop(
            {"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "continuationActive": True, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_rec["decision"], "stop")

        # 3. USER_CANCELED / MAX_TOKEN_BUDGET_EXCEEDED / ERROR MUST stop
        for reason in ("USER_CANCELED", "MAX_TOKEN_BUDGET_EXCEEDED", "ERROR"):
            res = BREAKER.handle_stop(
                {"terminationReason": reason, "fullyIdle": True, "continuationActive": False, "workspacePaths": [str(self.ws)]},
                POLICY,
            )
            self.assertEqual(res["decision"], "stop", f"Failed to stop on {reason}")

        # 4. Opt-in active with missing verification at HEAD -> continue
        res_cont = BREAKER.handle_stop(
            {"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "continuationActive": False, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_cont["decision"], "continue")

        # 5. Record fresh exit-0 verification at current HEAD -> now Stop allows clean stop (RT-09)
        AUDIT.process_post_tool(
            {
                "conversationId": "c-ver",
                "stepIdx": 10,
                "workspacePaths": [str(self.ws)],
                "toolCall": {"id": "v1", "name": "run_command", "args": {"CommandLine": "python -m unittest discover -s tests -v"}},
            },
            POLICY,
        )
        res_pass = BREAKER.handle_stop(
            {"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "continuationActive": False, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_pass["decision"], "stop")

    def test_dirty_working_tree_invalidates_prior_head_verification(self) -> None:
        state_dir = self.ws / ".autonomous-state"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "loop_control.json").write_text(
            json.dumps({"autonomousContinuationEnabled": True, "requireVerificationAtHead": True}),
            encoding="utf-8",
        )
        src_file = self.ws / "app.py"
        src_file.write_text("x = 1\n", encoding="utf-8")

        AUDIT.process_post_tool(
            {
                "conversationId": "c-dirty",
                "stepIdx": 1,
                "workspacePaths": [str(self.ws)],
                "toolCall": {"id": "v1", "name": "run_command", "args": {"CommandLine": ".venv\\Scripts\\python.exe -m pytest -q"}},
            },
            POLICY,
        )
        res_clean = BREAKER.handle_stop(
            {
                "conversationId": "c-dirty",
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
                "continuationActive": False,
                "workspacePaths": [str(self.ws)],
            },
            POLICY,
        )
        self.assertEqual(res_clean["decision"], "stop")

        # Edit working tree without advancing Git HEAD -> verification pass is stale!
        src_file.write_text("x = 2  # unverified edit\n", encoding="utf-8")
        res_dirty = BREAKER.handle_stop(
            {
                "conversationId": "c-dirty",
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
                "continuationActive": False,
                "workspacePaths": [str(self.ws)],
            },
            POLICY,
        )
        self.assertEqual(res_dirty["decision"], "continue")

    def test_multi_agent_stop_continuations_and_trip_not_wiped_by_sibling_agent(self) -> None:
        state_dir = self.ws / ".autonomous-state"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "loop_control.json").write_text(
            json.dumps({"autonomousContinuationEnabled": True, "requireVerificationAtHead": True}),
            encoding="utf-8",
        )
        # Agent A hits stopContinuation=1
        res_a1 = BREAKER.handle_stop(
            {
                "conversationId": "agent-A",
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
                "continuationActive": False,
                "workspacePaths": [str(self.ws)],
            },
            POLICY,
        )
        self.assertEqual(res_a1["decision"], "continue")

        # Agent A trips circuit breaker due to invocation limit
        res_a_trip = BREAKER.handle_pre_invocation(
            {"conversationId": "agent-A", "invocationNum": 99, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_a_trip["terminationBehavior"], "terminate")

        # Sibling Agent B runs a normal tool call
        AUDIT.process_post_tool(
            {
                "conversationId": "agent-B",
                "stepIdx": 1,
                "workspacePaths": [str(self.ws)],
                "toolCall": {"id": "b1", "name": "read_file", "args": {"Path": str(self.ws / "README.md")}},
            },
            POLICY,
        )

        # Agent A's stopContinuations and trip must remain intact, and top-level tripped must stay True
        state = json.loads((state_dir / "loop_state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["agents"]["agent-A"]["stopContinuations"], 1)
        self.assertTrue(state["agents"]["agent-A"]["tripped"])
        self.assertTrue(state["tripped"])
        self.assertIn("agent-A", state["trippedAgents"])

        res_a2 = BREAKER.handle_stop(
            {
                "conversationId": "agent-A",
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": True,
                "continuationActive": False,
                "workspacePaths": [str(self.ws)],
            },
            POLICY,
        )
        self.assertEqual(res_a2["decision"], "stop")


class TestAuditRedactionAndIdempotency(unittest.TestCase):
    """RT-07 & RT-10: Secret scrubbing in audit logs & duplicate mutating replay detection."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name)
        _init_fake_git(self.ws, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_audit_log_scrubs_all_synthetic_secrets(self) -> None:
        # Build synthetic test tokens dynamically so repo scanner stays clean
        fake_aws = "AKIA" + "0123456789ABCDEF"
        fake_gh = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        fake_sk = "sk-proj-" + "SuperSecretTestToken1234567890"
        fake_jwt = "eyJhbGci" + "OiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SignaturePayload123456"
        fake_bearer = "Bearer " + "TopSecretBearerValue987654321"
        fake_pem = (
            "-----BEGIN " + "RSA PRIVATE KEY-----\n"
            "MIIEFAKEKEYDATA\n"
            "-----END " + "RSA PRIVATE KEY-----"
        )

        AUDIT.process_post_tool(
            {
                "conversationId": "c-sec",
                "stepIdx": 1,
                "workspacePaths": [str(self.ws)],
                "toolCall": {
                    "id": "s1",
                    "name": "run_command",
                    "args": {"CommandLine": f"echo {fake_aws} {fake_gh} {fake_sk}"},
                },
                "error": f"Auth failed: {fake_bearer} jwt={fake_jwt}\n{fake_pem}",
            },
            POLICY,
        )
        audit_text = (self.ws / ".autonomous-state" / "audit.jsonl").read_text(encoding="utf-8")
        for secret in (fake_aws, fake_gh, fake_sk, fake_jwt, "TopSecretBearerValue987654321", "MIIEFAKEKEYDATA"):
            self.assertNotIn(secret, audit_text, f"Secret leaked into audit.jsonl: {secret}")
        self.assertIn("[REDACTED:", audit_text)

    def test_idempotency_replay_trips_at_unchanged_head_and_resets_on_new_head(self) -> None:
        mutating_call = {
            "conversationId": "c-idem",
            "stepIdx": 1,
            "workspacePaths": [str(self.ws)],
            "toolCall": {"id": "m1", "name": "write_file", "args": {"Path": str(self.ws / "a.txt"), "Content": "hello"}},
        }
        # 1 initial execution + 3 identical replays at unchanged HEAD -> duplicateReplayCount == 3 -> trip!
        for _ in range(4):
            AUDIT.process_post_tool(mutating_call, POLICY)

        res_trip = BREAKER.handle_pre_invocation(
            {"conversationId": "c-idem", "invocationNum": 5, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_trip["terminationBehavior"], "terminate")

        # Now start a fresh conversation and advance HEAD between identical writes -> should NOT trip
        _init_fake_git(self.ws, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        call_b = dict(mutating_call, conversationId="c-idem-2")
        AUDIT.process_post_tool(call_b, POLICY)
        _init_fake_git(self.ws, "cccccccccccccccccccccccccccccccccccccccc")
        AUDIT.process_post_tool(call_b, POLICY)
        res_ok = BREAKER.handle_pre_invocation(
            {"conversationId": "c-idem-2", "invocationNum": 3, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_ok["terminationBehavior"], "")

    def test_tracks_multiple_agents_independently_without_clobbering(self) -> None:
        AUDIT.process_post_tool(
            {
                "conversationId": "agent-parent",
                "lastUserInput": "Build login flow",
                "workspacePaths": [str(self.ws)],
                "toolCall": {"id": "p1", "name": "run_command", "args": {"CommandLine": "pytest"}},
            },
            POLICY,
        )
        AUDIT.process_post_tool(
            {
                "conversationId": "agent-sub-1",
                "lastUserInput": "Audit dependencies",
                "workspacePaths": [str(self.ws)],
                "toolCall": {"id": "s1", "name": "read_file", "args": {"Path": str(self.ws / "README.md")}},
                "error": "FileNotFoundError",
            },
            POLICY,
        )
        state = json.loads((self.ws / ".autonomous-state" / "loop_state.json").read_text(encoding="utf-8"))
        self.assertIn("agent-parent", state["agents"])
        self.assertIn("agent-sub-1", state["agents"])
        self.assertEqual(state["agents"]["agent-parent"]["consecutiveErrors"], 0)
        self.assertEqual(state["agents"]["agent-sub-1"]["consecutiveErrors"], 1)

        # Parent invocation remains clean despite subagent error
        res_parent = BREAKER.handle_pre_invocation(
            {"conversationId": "agent-parent", "invocationNum": 2, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_parent["terminationBehavior"], "")

    def test_emergency_stop_terminates_pre_invocation_and_allows_stop(self) -> None:
        BREAKER.COMMON.write_emergency_stop(self.ws, reason="Mobile pause")
        pre_res = BREAKER.handle_pre_invocation(
            {"conversationId": "c-stop", "invocationNum": 1, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(pre_res["terminationBehavior"], "terminate")
        stop_res = BREAKER.handle_stop(
            {"terminationReason": "NO_TOOL_CALL", "fullyIdle": True, "continuationActive": False, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(stop_res["decision"], "stop")

    def test_skill_telemetry_detects_skill_read_and_tracks_counts(self) -> None:
        skill_path = self.ws / "plugins" / "autonomous-core" / "skills" / "autonomous-task-loop" / "SKILL.md"
        AUDIT.process_post_tool(
            {
                "conversationId": "c-skill",
                "stepIdx": 1,
                "durationMs": 42,
                "workspacePaths": [str(self.ws)],
                "toolCall": {
                    "id": "sk1",
                    "name": "read_file",
                    "args": {"Path": str(skill_path)},
                },
            },
            POLICY,
        )
        audit_line = json.loads((self.ws / ".autonomous-state" / "audit.jsonl").read_text(encoding="utf-8").strip().splitlines()[-1])
        self.assertEqual(audit_line.get("activeSkill"), "autonomous-task-loop")
        self.assertEqual(audit_line.get("skillTrigger"), "skill_read")
        self.assertEqual(audit_line.get("durationMs"), 42)

        state = json.loads((self.ws / ".autonomous-state" / "loop_state.json").read_text(encoding="utf-8"))
        bucket = state["agents"]["c-skill"]
        self.assertEqual(bucket["lastSkill"], "autonomous-task-loop")
        self.assertEqual(bucket["skillInvocations"]["autonomous-task-loop"], 1)

    def test_verification_pattern_and_no_progress_breaker(self) -> None:
        (self.ws / "f.py").write_text("x = 1\n", encoding="utf-8")
        override_policy = dict(POLICY)
        override_policy["verificationCommandPrefixes"] = ["just verify"]
        for idx, cmd in enumerate(("node --test app.test.mjs", "flutter test", "just verify"), start=1):
            AUDIT.process_post_tool(
                {
                    "conversationId": f"c-ver-{idx}",
                    "stepIdx": idx,
                    "workspacePaths": [str(self.ws)],
                    "toolCall": {"id": f"v{idx}", "name": "terminal", "args": {"CommandLine": cmd}},
                },
                override_policy,
            )
        state = json.loads((self.ws / ".autonomous-state" / "loop_state.json").read_text(encoding="utf-8"))
        self.assertEqual(len(state.get("verifiedPasses", [])), 3)

        # 6 distinct non-mutating commands that leave workspace tree unchanged -> maxNoProgressIterations=5 trips
        for idx in range(1, 7):
            AUDIT.process_post_tool(
                {
                    "conversationId": "c-noprog",
                    "stepIdx": idx,
                    "workspacePaths": [str(self.ws)],
                    "toolCall": {"id": f"np{idx}", "name": "run_command", "args": {"CommandLine": f"git status --porcelain -- {idx}"}},
                },
                POLICY,
            )
        res_np = BREAKER.handle_pre_invocation(
            {"conversationId": "c-noprog", "invocationNum": 7, "workspacePaths": [str(self.ws)]},
            POLICY,
        )
        self.assertEqual(res_np["terminationBehavior"], "terminate")
        self.assertIn("No-progress", res_np["injectSteps"][0]["errorMessage"]["userMessage"])


if __name__ == "__main__":
    unittest.main()
