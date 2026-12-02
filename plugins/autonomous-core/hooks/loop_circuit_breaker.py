"""PreInvocation & Stop 6-dimensional circuit breaker for autonomous-core.

Implements:
- RT-05: Universal fail-closed exception handling & corrupt state trip
- RT-06: 6-dimensional loop/cost breaker (max invocations, consecutive errors,
  normalized error repeats, call velocity/min, wall-clock TTL, duplicate replays)
  plus SAFE Stop-hook semantics (defaults to ALLOW STOP; respects user cancel,
  `continuationActive`/`stop_hook_active`, and explicit opt-in control only)
- RT-09: Evidence-before-claim verification check anchored to current Git HEAD
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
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


def _load_loop_state(workspace: Path | None) -> tuple[dict[str, Any] | None, str | None]:
    """Read loop_state.json safely; return (state, error_message) on corruption."""
    if workspace is None:
        return {}, None
    state_path = workspace / COMMON.STATE_DIR_NAME / COMMON.LOOP_STATE_NAME
    if not state_path.is_file():
        return {}, None
    try:
        raw = state_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None, "Corrupt loop_state.json: root must be a JSON object."
        return data, None
    except Exception as exc:
        return None, f"Corrupt loop_state.json (fail-closed): {type(exc).__name__}"


def _load_loop_control(workspace: Path | None) -> dict[str, Any]:
    """Read optional opt-in loop_control.json (defaults to autonomous continuation OFF)."""
    if workspace is None:
        return {"autonomousContinuationEnabled": False}
    ctrl_path = workspace / COMMON.STATE_DIR_NAME / COMMON.LOOP_CONTROL_NAME
    if not ctrl_path.is_file():
        return {"autonomousContinuationEnabled": False}
    try:
        data = json.loads(ctrl_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"autonomousContinuationEnabled": False}
    except Exception:
        return {"autonomousContinuationEnabled": False}


def _evaluate_breaker_trips(
    state: dict[str, Any],
    invocation_num: int,
    policy: dict[str, Any],
    now_ts: float,
) -> str | None:
    """Check all 6 circuit-breaker dimensions; return trip reason or None."""
    cb = policy["circuitBreaker"]

    if state.get("tripped") is True:
        return str(state.get("tripReason") or "Circuit breaker previously tripped; human reset required.")

    max_inv = int(cb["maxInvocationsPerTurn"])
    if invocation_num > max_inv:
        return f"Invocation limit exceeded ({invocation_num} > {max_inv})."

    max_err = int(cb["maxConsecutiveErrors"])
    consec_err = int(state.get("consecutiveErrors", 0))
    if consec_err >= max_err:
        return f"Consecutive tool error limit reached ({consec_err} >= {max_err})."

    max_same_err = int(cb["maxIdenticalErrorRepeats"])
    err_counts = state.get("errorHashCounts", {})
    if isinstance(err_counts, dict):
        for sig, cnt in err_counts.items():
            if isinstance(cnt, int) and cnt >= max_same_err:
                return f"Normalized error signature `{sig}` repeated {cnt} times (limit {max_same_err})."

    max_cpm = int(cb["maxCallsPerMinute"])
    recent = [
        t for t in state.get("recentCallTimestamps", []) if isinstance(t, (int, float)) and now_ts - t <= 60.0
    ]
    if len(recent) > max_cpm:
        return f"Call velocity limit exceeded ({len(recent)} calls/min > {max_cpm})."

    max_wall = int(cb["maxWallClockSeconds"])
    started_at = state.get("startedAt")
    if isinstance(started_at, (int, float)) and (now_ts - started_at) > max_wall:
        return f"Wall-clock session TTL exceeded ({int(now_ts - started_at)}s > {max_wall}s)."

    max_replays = int(cb.get("maxDuplicateMutatingReplays", 3))
    replays = int(state.get("duplicateReplayCount", 0))
    if replays >= max_replays:
        return f"Duplicate idempotent replay threshold reached ({replays} >= {max_replays}) at unchanged Git HEAD (RT-10)."

    max_no_prog = int(cb.get("maxNoProgressIterations", 0) or 0)
    no_prog = int(state.get("noProgressIterations", 0))
    if max_no_prog > 0 and no_prog >= max_no_prog:
        return f"No-progress iteration limit reached ({no_prog} >= {max_no_prog}) with unchanged workspace tree."

    return None


def has_fresh_verification_at_head(workspace: Path | None, state: dict[str, Any]) -> bool:
    """Check whether audit state proves exit-0 verification at current Git HEAD and working tree (RT-09)."""
    if workspace is None:
        return False
    head = COMMON.get_git_head_sha(workspace)
    current_fp = COMMON.get_git_tree_fingerprint(workspace)
    passes = state.get("verifiedPasses", [])
    if not isinstance(passes, list):
        return False
    for p in passes:
        if not isinstance(p, dict) or p.get("gitHeadSha") != head:
            continue
        rec_fp = p.get("treeFingerprint")
        if rec_fp is None or rec_fp == current_fp:
            return True
    return False


def _select_agent_state(state: dict[str, Any], conv_id: str) -> dict[str, Any]:
    """Select per-agent bucket if present; fall back to top-level legacy state."""
    agents = state.get("agents")
    if conv_id and isinstance(agents, dict):
        bucket = agents.get(conv_id)
        if isinstance(bucket, dict):
            return bucket
        if state.get("conversationId") and state.get("conversationId") != conv_id:
            return {}
    elif conv_id and state.get("conversationId") and state.get("conversationId") != conv_id:
        return {}
    return state


def handle_pre_invocation(payload: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    """Evaluate PreInvocation budgets and terminate cleanly if tripped."""
    workspace = COMMON.get_primary_workspace(payload)
    stop_info = COMMON.read_emergency_stop(workspace)
    if stop_info is not None:
        return {
            "injectSteps": [
                {
                    "errorMessage": {
                        "userMessage": f"[autonomous-core] Remote Emergency Stop active: {stop_info['reason']}"
                    }
                }
            ],
            "terminationBehavior": "terminate",
        }

    invocation_num = int(payload.get("invocationNum", 0) or 0)
    now_ts = time.time()

    state, corrupt_err = _load_loop_state(workspace)
    if corrupt_err or state is None:
        return {
            "injectSteps": [
                {
                    "errorMessage": {
                        "userMessage": f"Autonomous circuit breaker fail-closed: {corrupt_err}"
                    }
                }
            ],
            "terminationBehavior": "terminate",
        }

    conv_id = str(payload.get("conversationId") or payload.get("session_id") or "")
    agent_state = _select_agent_state(state, conv_id)

    trip_reason = _evaluate_breaker_trips(agent_state, invocation_num, policy, now_ts)
    if trip_reason:
        if workspace is not None and workspace.is_dir():
            try:
                def _latch(cur: dict[str, Any]) -> dict[str, Any]:
                    cur["tripped"] = True
                    cur["tripReason"] = trip_reason
                    cur["updatedAt"] = now_ts
                    agents = cur.get("agents")
                    if conv_id and isinstance(agents, dict) and isinstance(agents.get(conv_id), dict):
                        agents[conv_id]["tripped"] = True
                        agents[conv_id]["tripReason"] = trip_reason
                        agents[conv_id]["updatedAt"] = now_ts
                    return cur
                COMMON.locked_state_update(workspace, _latch)
            except Exception:
                pass
        return {
            "injectSteps": [
                {
                    "errorMessage": {
                        "userMessage": f"[autonomous-core] Circuit breaker tripped: {trip_reason} Execution halted for human review."
                    }
                }
            ],
            "terminationBehavior": "terminate",
        }

    # Soft advisory warning when approaching error or replay thresholds
    cb = policy["circuitBreaker"]
    consec_err = int(agent_state.get("consecutiveErrors", 0))
    replays = int(agent_state.get("duplicateReplayCount", 0))
    if consec_err == int(cb["maxConsecutiveErrors"]) - 1 or replays == int(cb.get("maxDuplicateMutatingReplays", 3)) - 1:
        return {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": (
                            "[autonomous-core] Circuit-breaker warning: repeated errors or duplicate mutating replays detected. "
                            "STOP retrying variations, diagnose root cause, switch strategy, or escalate as INCONCLUSIVE."
                        )
                    }
                }
            ],
            "terminationBehavior": "",
        }

    return {"injectSteps": [], "terminationBehavior": ""}


def handle_stop(payload: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    """Safe Stop-hook semantics (RT-06): ALWAYS default to ALLOW STOP unless explicitly gated."""
    # 1. Recursion guard (Antigravity `continuationActive` + Claude Code `stop_hook_active`)
    if payload.get("continuationActive") is True or payload.get("stop_hook_active") is True:
        return {"decision": "stop", "reason": "Recursion guard active: allowing stop cleanly."}

    # 2. Never override user cancellation, errors, token limits, or custom hook termination
    term_reason = str(payload.get("terminationReason") or "NO_TOOL_CALL")
    if term_reason != "NO_TOOL_CALL":
        return {"decision": "stop", "reason": f"Non-normal termination `{term_reason}`: allowing stop."}

    # 3. Never fight active background tasks
    if payload.get("fullyIdle") is False:
        return {"decision": "stop", "reason": "Background tasks still running: allowing stop."}

    workspace = COMMON.get_primary_workspace(payload)
    if COMMON.read_emergency_stop(workspace) is not None:
        return {"decision": "stop", "reason": "Remote Emergency Stop active: allowing stop cleanly."}

    control = _load_loop_control(workspace)
    if control.get("autonomousContinuationEnabled") is not True:
        return {"decision": "stop", "reason": "Autonomous Stop continuation is disabled (safe default)."}

    state, corrupt_err = _load_loop_state(workspace)
    if corrupt_err or state is None:
        return {"decision": "stop", "reason": f"Corrupt state ({corrupt_err}): failing safe by allowing stop."}

    now_ts = time.time()
    conv_id = str(payload.get("conversationId") or payload.get("session_id") or "")
    agent_state = _select_agent_state(state, conv_id)

    trip_reason = _evaluate_breaker_trips(agent_state, invocation_num=0, policy=policy, now_ts=now_ts)
    if trip_reason:
        return {"decision": "stop", "reason": f"Circuit breaker tripped ({trip_reason}): allowing stop."}

    max_cont = int(policy["circuitBreaker"]["maxStopContinuations"])
    cont_count = int(agent_state.get("stopContinuations", 0))
    if cont_count >= max_cont:
        return {"decision": "stop", "reason": f"Max Stop continuations reached ({cont_count}/{max_cont})."}

    # Require fresh verification evidence at current HEAD only when explicitly requested by loop_control.json
    if control.get("requireVerificationAtHead") is True and not has_fresh_verification_at_head(workspace, state):
        if workspace is not None and workspace.is_dir():
            try:
                def _inc(cur: dict[str, Any]) -> dict[str, Any]:
                    if conv_id:
                        agents = cur.get("agents")
                        if not isinstance(agents, dict):
                            agents = {}
                            cur["agents"] = agents
                        bucket = agents.get(conv_id)
                        if not isinstance(bucket, dict):
                            bucket = {"conversationId": conv_id, "stopContinuations": 0}
                            agents[conv_id] = bucket
                        bucket["stopContinuations"] = int(bucket.get("stopContinuations", 0)) + 1
                        bucket["updatedAt"] = now_ts
                        cur["stopContinuations"] = max(
                            int(cur.get("stopContinuations", 0)),
                            int(bucket["stopContinuations"]),
                        )
                    else:
                        cur["stopContinuations"] = int(cur.get("stopContinuations", 0)) + 1
                    cur["updatedAt"] = now_ts
                    return cur
                COMMON.locked_state_update(workspace, _inc)
            except Exception:
                return {"decision": "stop", "reason": "Unable to persist continuation count: allowing stop."}
        return {
            "decision": "continue",
            "reason": (
                "[autonomous-core] Fresh exit-0 verification evidence is missing at current Git HEAD. "
                "Run the project verification command once, or report verdict INCONCLUSIVE and escalate."
            ),
        }

    return {"decision": "stop", "reason": "Verification satisfied or not required: allowing stop."}


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--event", choices=("pre-invocation", "stop"), required=True)
    parser.add_argument("--policy", default=None)
    args, _ = parser.parse_known_args(argv)

    try:
        policy_path = Path(args.policy) if args.policy else None
        base_policy = COMMON.load_policy(policy_path)
        max_bytes = int(base_policy.get("maxStdinBytes", COMMON.DEFAULT_MAX_STDIN_BYTES))
        payload = COMMON.read_bounded_json_stdin(max_bytes=max_bytes)
        ws = COMMON.get_primary_workspace(payload)
        policy = COMMON.apply_project_policy_override(base_policy, ws)

        if args.event == "pre-invocation":
            result = handle_pre_invocation(payload, policy)
        else:
            result = handle_stop(payload, policy)

        sys.stdout.write(json.dumps(result, ensure_ascii=True) + "\n")
        sys.stdout.flush()
        return 0
    except BaseException as exc:  # RT-05: Fail-closed
        safe_err = COMMON.redact_secrets(f"{type(exc).__name__}: {exc}")[:200]
        sys.stderr.write(f"[autonomous-core:loop_circuit_breaker] fail-closed error: {safe_err}\n")
        if args.event == "pre-invocation":
            out: dict[str, Any] = {
                "injectSteps": [
                    {"errorMessage": {"userMessage": f"[autonomous-core] Circuit breaker fail-closed: {safe_err}"}}
                ],
                "terminationBehavior": "terminate",
            }
        else:
            out = {"decision": "stop", "reason": f"Fail-safe stop due to hook error: {safe_err}"}
        sys.stdout.write(json.dumps(out, ensure_ascii=True) + "\n")
        sys.stdout.flush()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
