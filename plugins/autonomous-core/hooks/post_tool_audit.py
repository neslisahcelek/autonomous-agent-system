"""PostToolUse zero-raw-content redacted auditor, evidence tracker & idempotency ledger.

Implements:
- RT-06: Sliding-window call timestamps & normalized error hash counters in loop_state.json
- RT-07: Zero raw stdout/file content persistence + automatic regex secret redaction + log rotation
- RT-09: Git HEAD-anchored verification evidence ledger (`verifiedPasses`)
- RT-10: Deterministic `(conversationId, gitHeadSha, toolName, argsHash)` duplicate replay tracking
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any


def _load_common() -> Any:
    common_path = Path(__file__).resolve().parent / "common.py"
    spec = importlib.util.spec_from_file_location("_autonomous_core_common", str(common_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load sibling helper module: {common_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COMMON = _load_common()

EXEC_TOOL_NAMES = frozenset(
    {
        "run_command",
        "bash",
        "execute_command",
        "shell",
        "terminal",
        "run_shell_command",
        "powershell",
        "cmd",
    }
)

MUTATING_OR_EXEC_TOOLS = EXEC_TOOL_NAMES | frozenset(
    {
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write",
        "edit",
        "multiedit",
        "notebookedit",
        "create_file",
        "delete_file",
        "patch_file",
        "apply_patch",
    }
)

VERIFICATION_CMD_PATTERN = re.compile(
    r"(?i)^\s*(?:"
    r"pytest"
    r"|(?:(?:\.venv[\\/](?:Scripts[\\/]python(?:\.exe)?|bin[\\/]python3?)|python3?(?:\.exe)?)(?:\s+-I\s+-B\s+-X\s+utf8)?\s+-m\s+(?:unittest|pytest|py_compile))"
    r"|npm\s+(?:--prefix\s+\S+\s+)?(?:test|run\s+(?:test|lint|typecheck|build|check)\b)"
    r"|node\s+--test\b"
    r"|(?:\.[\\/])?gradlew(?:\.bat)?\s+(?:test|check|testdebugunittest|lintdebug|assembledebug|compiledebugkotlin)\b"
    r"|(?:flutter|dart)\s+(?:test|analyze)\b"
    r"|tsc\s+--noemit|ruff\s+check|flake8|mypy|go\s+(?:test|vet)|cargo\s+(?:test|check)|dotnet\s+(?:test|build)"
    r")\b"
)

QUOTA_ERROR_PATTERN = re.compile(
    r"(?i)(?:\b(?:429|resource_exhausted|insufficient_quota|too\s+many\s+requests|rate[\s_-]*limit(?:ed|s)?|quota[\s_-]*exceeded|usage\s+limit\s+reached|credit\s+balance\s+is\s+too\s+low)\b)"
)
RETRY_AFTER_PATTERN = re.compile(
    r"(?i)(?:retry[\s_-]*after|try\s+again\s+in)\s*[:=]?\s*(\d{1,5})\s*(s|sec|secs|seconds|m|min|mins|minutes)?"
)
QUOTA_BACKOFF_SCHEDULE = (60, 180, 300, 600)


def _detect_quota_pause(raw_error: str, retry_count: int) -> tuple[bool, int]:
    if not raw_error or not QUOTA_ERROR_PATTERN.search(raw_error):
        return False, 0
    m = RETRY_AFTER_PATTERN.search(raw_error)
    if m:
        val = int(m.group(1))
        unit = (m.group(2) or "s").lower()
        secs = val * 60 if unit.startswith("m") else val
        return True, max(5, min(secs, 3600))
    idx = min(max(0, retry_count), len(QUOTA_BACKOFF_SCHEDULE) - 1)
    return True, QUOTA_BACKOFF_SCHEDULE[idx]


def _matches_verification_cmd(cmd_text: str, policy: dict[str, Any]) -> bool:
    if not cmd_text:
        return False
    if VERIFICATION_CMD_PATTERN.search(cmd_text):
        return True
    stripped = cmd_text.strip().casefold()
    for pref in policy.get("verificationCommandPrefixes", []):
        if isinstance(pref, str):
            p = pref.strip().casefold()
            if p and (stripped == p or stripped.startswith(p + " ") or stripped.startswith(p + "\t")):
                return True
    return False


SKILL_PATH_RE = re.compile(r"(?:^|[\\/])skills[\\/]([a-z0-9-]+)[\\/]SKILL\.md$", re.IGNORECASE)


def _detect_skill_context(tool_name: str, args: dict[str, Any], payload: dict[str, Any]) -> tuple[str, str]:
    """Detect active skill name & trigger mode without storing raw prompts or contents."""
    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    raw_skill = payload.get("skillName") or tool_call.get("skillName") or ""
    if isinstance(raw_skill, str) and raw_skill.strip():
        raw_trig = payload.get("skillTrigger") or tool_call.get("skillTrigger") or "explicit"
        trig = str(raw_trig).strip()[:32] if isinstance(raw_trig, str) and raw_trig.strip() else "explicit"
        return COMMON.redact_secrets(raw_skill.strip())[:64], trig

    if tool_name.lower() in ("read_file", "view_file", "read"):
        for key in ("Path", "path", "TargetFile", "AbsolutePath", "file_path", "filePath"):
            val = args.get(key)
            if isinstance(val, str) and val:
                m = SKILL_PATH_RE.search(val.strip())
                if m:
                    return m.group(1).lower()[:64], "skill_read"
    return "", ""


def _summarize_args_redacted(tool_name: str, args: dict[str, Any]) -> str:
    """Create a short, secret-redacted summary without storing raw file contents (RT-07)."""
    low = tool_name.lower()
    if low in EXEC_TOOL_NAMES:
        cmd = str(args.get("CommandLine") or args.get("command") or args.get("cmd") or "")
        return COMMON.redact_secrets(cmd)[:200]
    for key in ("Path", "path", "TargetFile", "AbsolutePath", "file_path", "DirectoryPath"):
        val = args.get(key)
        if isinstance(val, str) and val:
            return COMMON.redact_secrets(f"path={val}")[:200]
    keys = sorted(str(k) for k in args.keys())[:10]
    return f"arg_keys={','.join(keys)}"


def process_post_tool(payload: dict[str, Any], policy: dict[str, Any]) -> None:
    workspace = COMMON.get_primary_workspace(payload)
    if workspace is None or not workspace.is_dir():
        return

    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tool_name = str(tool_call.get("name") or payload.get("tool_name") or "unknown")
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else (
        payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    )
    conversation_id = str(payload.get("conversationId") or payload.get("session_id") or "default")
    agent_role = os.environ.get("AUTONOMOUS_AGENT_ROLE", "").strip().lower() or "primary"
    last_user_input = COMMON.redact_secrets(str(payload.get("lastUserInput") or "")).strip()[:140]
    step_idx = payload.get("stepIdx")
    raw_error = str(payload.get("error") or "")
    has_error = bool(raw_error.strip())

    git_head = COMMON.get_git_head_sha(workspace)
    tree_fp = COMMON.get_git_tree_fingerprint(workspace)
    args_hash = COMMON.canonical_args_hash(args)
    summary = _summarize_args_redacted(tool_name, args)
    redacted_error = COMMON.redact_secrets(raw_error)[:240] if has_error else ""
    norm_err_hash = COMMON.normalize_error_signature(raw_error) if has_error else ""
    active_skill, skill_trigger = _detect_skill_context(tool_name, args, payload)
    raw_dur = payload.get("durationMs") if payload.get("durationMs") is not None else tool_call.get("durationMs")
    duration_ms = int(raw_dur) if isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool) and raw_dur >= 0 else None
    now_ts = time.time()

    cb_cfg = policy.get("circuitBreaker", {})
    max_audit_bytes = int(cb_cfg.get("maxAuditBytes", COMMON.DEFAULT_MAX_STDIN_BYTES))

    audit_entry: dict[str, Any] = {
        "timestamp": COMMON.utc_now_iso(),
        "conversationId": conversation_id,
        "agentRole": agent_role,
        "stepIdx": step_idx,
        "toolName": tool_name,
        "gitHeadSha": git_head,
        "argsHash": args_hash,
        "summary": summary,
        "exitStatus": "error" if has_error else "ok",
        "error": redacted_error,
        "normalizedErrorHash": norm_err_hash,
    }
    if active_skill:
        audit_entry["activeSkill"] = active_skill
        audit_entry["skillTrigger"] = skill_trigger
    if duration_ms is not None:
        audit_entry["durationMs"] = duration_ms
    COMMON.append_audit_record(workspace, audit_entry, max_bytes=max_audit_bytes)

    is_mutating = tool_name.lower() in MUTATING_OR_EXEC_TOOLS
    cmd_text = str(args.get("CommandLine") or args.get("command") or args.get("cmd") or "")
    is_verification_cmd = (tool_name.lower() in EXEC_TOOL_NAMES) and _matches_verification_cmd(cmd_text, policy)

    def _new_agent_bucket() -> dict[str, Any]:
        return {
            "conversationId": conversation_id,
            "role": agent_role,
            "lastUserInput": last_user_input,
            "startedAt": now_ts,
            "updatedAt": now_ts,
            "lastGitHeadSha": git_head,
            "lastTreeFingerprint": tree_fp,
            "noProgressIterations": 0,
            "lastTool": tool_name,
            "lastSummary": summary,
            "lastStatus": "error" if has_error else "ok",
            "consecutiveErrors": 0,
            "errorHashCounts": {},
            "recentCallTimestamps": [],
            "stopContinuations": 0,
            "tripped": False,
            "tripReason": "",
            "idempotencyLedger": {},
            "duplicateReplayCount": 0,
            "totalCalls": 0,
            "lastSkill": "",
            "skillInvocations": {},
        }

    def _update_bucket(bucket: dict[str, Any]) -> dict[str, Any]:
        bucket["role"] = agent_role
        if last_user_input:
            bucket["lastUserInput"] = last_user_input
        bucket["lastTool"] = tool_name
        bucket["lastSummary"] = summary
        bucket["lastStatus"] = "error" if has_error else "ok"
        bucket["totalCalls"] = int(bucket.get("totalCalls", 0)) + 1
        if active_skill:
            bucket["lastSkill"] = active_skill
            scounts = dict(bucket.get("skillInvocations", {}))
            scounts[active_skill] = int(scounts.get(active_skill, 0)) + 1
            if len(scounts) > 30:
                top_skills = sorted(scounts.items(), key=lambda kv: kv[1], reverse=True)[:30]
                scounts = dict(top_skills)
            bucket["skillInvocations"] = scounts

        recent = [t for t in bucket.get("recentCallTimestamps", []) if isinstance(t, (int, float)) and now_ts - t <= 60.0]
        recent.append(now_ts)
        bucket["recentCallTimestamps"] = recent[-200:]

        if bucket.get("lastGitHeadSha") != git_head:
            bucket["lastGitHeadSha"] = git_head
            bucket["duplicateReplayCount"] = 0

        err_counts = dict(bucket.get("errorHashCounts", {}))
        if has_error:
            is_quota, wait_secs = _detect_quota_pause(raw_error, int(bucket.get("quotaRetryCount", 0)))
            if is_quota:
                bucket["lastStatus"] = "quota_paused"
                bucket["quotaPaused"] = True
                bucket["quotaReason"] = redacted_error[:180]
                bucket["quotaRetryCount"] = int(bucket.get("quotaRetryCount", 0)) + 1
                bucket["quotaResumeAfter"] = now_ts + wait_secs
            else:
                bucket["consecutiveErrors"] = int(bucket.get("consecutiveErrors", 0)) + 1
                err_counts[norm_err_hash] = int(err_counts.get(norm_err_hash, 0)) + 1
        else:
            bucket["consecutiveErrors"] = 0
            bucket["quotaPaused"] = False
            bucket["quotaReason"] = ""
            bucket["quotaRetryCount"] = 0
            bucket["quotaResumeAfter"] = 0
        bucket["errorHashCounts"] = err_counts

        if is_mutating:
            prev_fp = bucket.get("lastTreeFingerprint")
            if is_verification_cmd and not has_error:
                bucket["noProgressIterations"] = 0
            elif isinstance(prev_fp, str) and prev_fp == tree_fp and not has_error:
                bucket["noProgressIterations"] = int(bucket.get("noProgressIterations", 0)) + 1
            elif isinstance(prev_fp, str) and prev_fp != tree_fp:
                bucket["noProgressIterations"] = 0
            bucket["lastTreeFingerprint"] = tree_fp

            ledger = dict(bucket.get("idempotencyLedger", {}))
            action_key = f"{git_head}:{tool_name.lower()}:{args_hash}"
            prev = ledger.get(action_key)
            if isinstance(prev, dict) and prev.get("exitStatus") == "ok" and not is_verification_cmd:
                bucket["duplicateReplayCount"] = int(bucket.get("duplicateReplayCount", 0)) + 1
            ledger[action_key] = {
                "toolName": tool_name,
                "gitHeadSha": git_head,
                "exitStatus": "error" if has_error else "ok",
                "count": int(prev.get("count", 0)) + 1 if isinstance(prev, dict) else 1,
                "lastSeen": now_ts,
            }
            if len(ledger) > 100:
                oldest = sorted(ledger.items(), key=lambda kv: kv[1].get("lastSeen", 0))[:25]
                for k, _ in oldest:
                    ledger.pop(k, None)
            bucket["idempotencyLedger"] = ledger

        bucket["updatedAt"] = now_ts
        return bucket

    def _update(state: dict[str, Any]) -> dict[str, Any]:
        agents = dict(state.get("agents", {})) if isinstance(state.get("agents"), dict) else {}
        existing_bucket = agents.get(conversation_id)
        if not isinstance(existing_bucket, dict):
            existing_bucket = _new_agent_bucket()
        updated_bucket = _update_bucket(existing_bucket)
        agents[conversation_id] = updated_bucket

        # Bound stored agents to 30 most recently active
        if len(agents) > 30:
            oldest_agents = sorted(agents.items(), key=lambda kv: kv[1].get("updatedAt", 0))[: len(agents) - 30]
            for k, _ in oldest_agents:
                agents.pop(k, None)

        passes = list(state.get("verifiedPasses", [])) if isinstance(state.get("verifiedPasses"), list) else []
        if is_verification_cmd and not has_error:
            passes.append(
                {
                    "gitHeadSha": git_head,
                    "treeFingerprint": tree_fp,
                    "commandHash": args_hash,
                    "summary": summary,
                    "timestamp": COMMON.utc_now_iso(),
                }
            )
            passes = passes[-30:]

        # Keep top-level fields synced without erasing other agents' trips or stopContinuations
        synced = dict(updated_bucket)
        synced["agents"] = agents
        synced["verifiedPasses"] = passes
        tripped_agents = [
            cid for cid, b in agents.items() if isinstance(b, dict) and b.get("tripped") is True
        ]
        synced["tripped"] = bool(tripped_agents)
        synced["trippedAgents"] = tripped_agents
        if tripped_agents and not synced.get("tripReason"):
            first_tripped = agents.get(tripped_agents[0], {})
            synced["tripReason"] = str(first_tripped.get("tripReason") or "")
        synced["stopContinuations"] = max(
            (int(b.get("stopContinuations", 0)) for b in agents.values() if isinstance(b, dict)),
            default=0,
        )
        return synced

    COMMON.locked_state_update(workspace, _update)


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--policy", default=None)
    args, _ = parser.parse_known_args(argv)

    try:
        policy_path = Path(args.policy) if args.policy else None
        base_policy = COMMON.load_policy(policy_path)
        max_bytes = int(base_policy.get("maxStdinBytes", COMMON.DEFAULT_MAX_STDIN_BYTES))
        payload = COMMON.read_bounded_json_stdin(max_bytes=max_bytes)
        ws = COMMON.get_primary_workspace(payload)
        policy = COMMON.apply_project_policy_override(base_policy, ws)
        process_post_tool(payload, policy)
    except BaseException as exc:
        safe_err = COMMON.redact_secrets(f"{type(exc).__name__}: {exc}")[:200]
        sys.stderr.write(f"[autonomous-core:post_tool_audit] audit warning: {safe_err}\n")

    # Antigravity PostToolUse contract expects `{}` on stdout
    sys.stdout.write("{}\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
