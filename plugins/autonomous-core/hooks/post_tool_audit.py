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

MUTATING_OR_EXEC_TOOLS = frozenset(
    {
        "run_command",
        "bash",
        "execute_command",
        "shell",
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write",
        "edit",
        "multiedit",
        "delete_file",
        "patch_file",
    }
)

VERIFICATION_CMD_PATTERN = re.compile(
    r"(?i)^\s*(?:pytest|python(?:\s+-I\s+-B\s+-X\s+utf8)?\s+-m\s+(?:unittest|pytest|py_compile)|python3\s+-m\s+(?:unittest|pytest|py_compile)|npm\s+(?:test|run\s+(?:test|lint|typecheck|build|check))|tsc\s+--noemit|ruff\s+check|flake8|mypy|go\s+(?:test|vet)|cargo\s+(?:test|check)|dotnet\s+(?:test|build))\b"
)


def _summarize_args_redacted(tool_name: str, args: dict[str, Any]) -> str:
    """Create a short, secret-redacted summary without storing raw file contents (RT-07)."""
    low = tool_name.lower()
    if low in ("run_command", "bash", "execute_command", "shell"):
        cmd = str(args.get("CommandLine") or args.get("command") or "")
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
    step_idx = payload.get("stepIdx")
    raw_error = str(payload.get("error") or "")
    has_error = bool(raw_error.strip())

    git_head = COMMON.get_git_head_sha(workspace)
    args_hash = COMMON.canonical_args_hash(args)
    summary = _summarize_args_redacted(tool_name, args)
    redacted_error = COMMON.redact_secrets(raw_error)[:240] if has_error else ""
    norm_err_hash = COMMON.normalize_error_signature(raw_error) if has_error else ""
    now_ts = time.time()

    cb_cfg = policy.get("circuitBreaker", {})
    max_audit_bytes = int(cb_cfg.get("maxAuditBytes", COMMON.DEFAULT_MAX_STDIN_BYTES))

    audit_entry = {
        "timestamp": COMMON.utc_now_iso(),
        "conversationId": conversation_id,
        "stepIdx": step_idx,
        "toolName": tool_name,
        "gitHeadSha": git_head,
        "argsHash": args_hash,
        "summary": summary,
        "exitStatus": "error" if has_error else "ok",
        "error": redacted_error,
        "normalizedErrorHash": norm_err_hash,
    }
    COMMON.append_audit_record(workspace, audit_entry, max_bytes=max_audit_bytes)

    is_mutating = tool_name.lower() in MUTATING_OR_EXEC_TOOLS
    cmd_text = str(args.get("CommandLine") or args.get("command") or "")
    is_verification_cmd = (tool_name.lower() in ("run_command", "bash", "execute_command", "shell")) and bool(
        VERIFICATION_CMD_PATTERN.search(cmd_text)
    )

    def _update(state: dict[str, Any]) -> dict[str, Any]:
        if state.get("conversationId") != conversation_id:
            state = {
                "conversationId": conversation_id,
                "startedAt": now_ts,
                "lastGitHeadSha": git_head,
                "consecutiveErrors": 0,
                "errorHashCounts": {},
                "recentCallTimestamps": [],
                "stopContinuations": 0,
                "tripped": False,
                "tripReason": "",
                "idempotencyLedger": {},
                "duplicateReplayCount": 0,
                "verifiedPasses": [],
            }

        # Sliding 60-second call velocity tracker (RT-06)
        recent = [t for t in state.get("recentCallTimestamps", []) if isinstance(t, (int, float)) and now_ts - t <= 60.0]
        recent.append(now_ts)
        state["recentCallTimestamps"] = recent[-200:]

        # Reset HEAD-bound replay counter when Git HEAD advances cleanly
        if state.get("lastGitHeadSha") != git_head:
            state["lastGitHeadSha"] = git_head
            state["duplicateReplayCount"] = 0

        # Error streak & normalized signature tracking (RT-06)
        err_counts = dict(state.get("errorHashCounts", {}))
        if has_error:
            state["consecutiveErrors"] = int(state.get("consecutiveErrors", 0)) + 1
            err_counts[norm_err_hash] = int(err_counts.get(norm_err_hash, 0)) + 1
        else:
            state["consecutiveErrors"] = 0
        state["errorHashCounts"] = err_counts

        # Idempotency action ledger (RT-10)
        if is_mutating:
            ledger = dict(state.get("idempotencyLedger", {}))
            action_key = f"{git_head}:{tool_name.lower()}:{args_hash}"
            prev = ledger.get(action_key)
            if isinstance(prev, dict) and prev.get("exitStatus") == "ok" and not is_verification_cmd:
                state["duplicateReplayCount"] = int(state.get("duplicateReplayCount", 0)) + 1
            ledger[action_key] = {
                "toolName": tool_name,
                "gitHeadSha": git_head,
                "exitStatus": "error" if has_error else "ok",
                "count": int(prev.get("count", 0)) + 1 if isinstance(prev, dict) else 1,
                "lastSeen": now_ts,
            }
            # Keep ledger bounded
            if len(ledger) > 100:
                oldest = sorted(ledger.items(), key=lambda kv: kv[1].get("lastSeen", 0))[:25]
                for k, _ in oldest:
                    ledger.pop(k, None)
            state["idempotencyLedger"] = ledger

        # Cryptographic-style Git HEAD verification evidence ledger (RT-09)
        if is_verification_cmd and not has_error:
            passes = list(state.get("verifiedPasses", []))
            passes.append(
                {
                    "gitHeadSha": git_head,
                    "commandHash": args_hash,
                    "summary": summary,
                    "timestamp": COMMON.utc_now_iso(),
                }
            )
            state["verifiedPasses"] = passes[-30:]

        state["updatedAt"] = now_ts
        return state

    COMMON.locked_state_update(workspace, _update)


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--policy", default=None)
    args, _ = parser.parse_known_args(argv)

    try:
        policy_path = Path(args.policy) if args.policy else None
        policy = COMMON.load_policy(policy_path)
        max_bytes = int(policy.get("maxStdinBytes", COMMON.DEFAULT_MAX_STDIN_BYTES))
        payload = COMMON.read_bounded_json_stdin(max_bytes=max_bytes)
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
