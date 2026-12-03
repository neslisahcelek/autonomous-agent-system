"""Zero-dependency autonomous task-queue runner with quota/rate-limit auto-wait & auto-resume.

Reads `.agent-state/task_state.json`, executes one task at a time with fresh context via the
configured agent CLI command, detects HTTP 429 / quota / rate-limit errors, sleeps with
exponential backoff (or parsed Retry-After), and automatically resumes from the same task
while honoring Mission Control's `.autonomous-state/emergency_stop.flag`.

Usage:
    python -I -B -X utf8 scripts/autonomous_runner.py --target <project_dir> --cmd "<cli command with {task_id} {task_title}>" [--backoff 60,180,300,600] [--max-quota-retries 12] [--max-tasks 20]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
COMMON_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "common.py"
RUNNER_STATE_NAME = "runner_state.json"

QUOTA_PATTERN = re.compile(
    r"(?i)(?:\b(?:429|resource_exhausted|insufficient_quota|too\s+many\s+requests|rate[\s_-]*limit(?:ed|s)?|quota[\s_-]*exceeded|usage\s+limit\s+reached|credit\s+balance\s+is\s+too\s+low)\b)"
)
RETRY_AFTER_PATTERN = re.compile(
    r"(?i)(?:retry[\s_-]*after|try\s+again\s+in)\s*[:=]?\s*(\d{1,5})\s*(s|sec|secs|seconds|m|min|mins|minutes)?"
)


def _load_common() -> Any:
    spec = importlib.util.spec_from_file_location("_autonomous_core_common_runner", str(COMMON_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load shared helper module: {COMMON_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


COMMON = _load_common()


def _write_runner_state(target: Path, state: dict[str, Any]) -> None:
    state_dir = target / COMMON.STATE_DIR_NAME
    state_dir.mkdir(parents=True, exist_ok=True)
    out_path = state_dir / RUNNER_STATE_NAME
    if out_path.exists() and COMMON.is_reparse_or_symlink_path(out_path):
        raise ValueError(f"Refusing to overwrite symlink runner state: {out_path}")
    state["updatedAt"] = COMMON.utc_now_iso()
    out_path.write_text(json.dumps(state, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")


def _pick_next_task(target: Path) -> dict[str, str] | None:
    ts_path = target / ".agent-state" / "task_state.json"
    if not ts_path.is_file() or COMMON.is_reparse_or_symlink_path(ts_path):
        return None
    try:
        data = json.loads(ts_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        return None
    for status_pref in ("in_progress", "pending"):
        for item in tasks:
            if not isinstance(item, dict):
                continue
            if str(item.get("status") or "").lower() == status_pref:
                return {
                    "id": str(item.get("id") or "task"),
                    "title": str(item.get("title") or item.get("name") or "Untitled task"),
                }
    return None


def _detect_quota_wait(output_text: str, retry_idx: int, schedule: list[int]) -> tuple[bool, int]:
    if not output_text or not QUOTA_PATTERN.search(output_text):
        return False, 0
    m = RETRY_AFTER_PATTERN.search(output_text)
    if m:
        val = int(m.group(1))
        unit = (m.group(2) or "s").lower()
        secs = val * 60 if unit.startswith("m") else val
        return True, max(1, min(secs, 3600))
    idx = min(max(0, retry_idx), len(schedule) - 1)
    return True, schedule[idx]


def _sleep_interruptible(target: Path, seconds: int) -> bool:
    """Sleep up to `seconds`, returning False immediately if emergency_stop.flag appears."""
    end_ts = time.time() + max(0, seconds)
    while time.time() < end_ts:
        if COMMON.read_emergency_stop(target) is not None:
            return False
        remaining = end_ts - time.time()
        time.sleep(min(1.0, max(0.05, remaining)))
    return COMMON.read_emergency_stop(target) is None


def run_autonomous_loop(
    target_dir: Path,
    cmd_template: str,
    backoff_schedule: list[int],
    max_quota_retries: int = 12,
    max_tasks: int = 20,
    max_task_failures: int = 3,
    task_timeout_seconds: int = 1200,
) -> dict[str, Any]:
    resolved = Path(os.path.realpath(str(target_dir)))
    if not resolved.is_dir() or COMMON.is_reparse_or_symlink_path(resolved):
        raise ValueError(f"Target must be an existing non-symlink directory: {target_dir}")

    state: dict[str, Any] = {
        "status": "running",
        "currentTaskId": "",
        "currentTaskTitle": "",
        "completedRuns": 0,
        "quotaRetryCount": 0,
        "quotaWaitSeconds": 0,
        "quotaResumeAt": 0,
        "lastExitCode": 0,
        "lastError": "",
    }
    _write_runner_state(resolved, state)

    quota_retries = 0
    consecutive_failures = 0
    runs = 0

    while runs < max_tasks:
        stop_info = COMMON.read_emergency_stop(resolved)
        if stop_info is not None:
            state["status"] = "stopped_emergency"
            state["lastError"] = str(stop_info.get("reason") or "Emergency stop active")
            _write_runner_state(resolved, state)
            return state

        task = _pick_next_task(resolved)
        if task is None:
            state["status"] = "completed"
            state["currentTaskId"] = ""
            state["currentTaskTitle"] = ""
            state["quotaWaitSeconds"] = 0
            state["quotaResumeAt"] = 0
            _write_runner_state(resolved, state)
            return state

        state["status"] = "running"
        state["currentTaskId"] = task["id"]
        state["currentTaskTitle"] = task["title"]
        state["quotaWaitSeconds"] = 0
        state["quotaResumeAt"] = 0
        _write_runner_state(resolved, state)

        cmd_str = (
            cmd_template.replace("{task_id}", task["id"])
            .replace("{task_title}", task["title"])
            .replace("{workspace}", str(resolved))
        )

        try:
            proc = subprocess.run(
                cmd_str,
                cwd=str(resolved),
                shell=True,
                capture_output=True,
                text=True,
                timeout=task_timeout_seconds,
                check=False,
            )
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            combined = f"Task execution exceeded timeout ({task_timeout_seconds}s)."
            rc = 124

        state["lastExitCode"] = rc

        if rc == 0:
            runs += 1
            quota_retries = 0
            consecutive_failures = 0
            state["completedRuns"] = runs
            state["quotaRetryCount"] = 0
            state["lastError"] = ""
            _write_runner_state(resolved, state)
            continue

        is_quota, wait_secs = _detect_quota_wait(combined, quota_retries, backoff_schedule)
        if is_quota:
            quota_retries += 1
            state["quotaRetryCount"] = quota_retries
            state["lastError"] = COMMON.redact_secrets(combined)[:220]
            if quota_retries > max_quota_retries:
                state["status"] = "quota_exhausted"
                _write_runner_state(resolved, state)
                return state
            state["status"] = "waiting_quota"
            state["quotaWaitSeconds"] = wait_secs
            state["quotaResumeAt"] = int(time.time() + wait_secs)
            _write_runner_state(resolved, state)
            if not _sleep_interruptible(resolved, wait_secs):
                state["status"] = "stopped_emergency"
                _write_runner_state(resolved, state)
                return state
            continue

        consecutive_failures += 1
        state["lastError"] = COMMON.redact_secrets(combined)[:220]
        if consecutive_failures >= max_task_failures:
            state["status"] = "failed"
            _write_runner_state(resolved, state)
            return state
        _write_runner_state(resolved, state)

    state["status"] = "max_tasks_reached"
    _write_runner_state(resolved, state)
    return state


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Run autonomous task queue with automatic quota/rate-limit backoff and resume."
    )
    parser.add_argument("--target", required=True, help="Target project root directory")
    parser.add_argument(
        "--cmd",
        required=True,
        help="Shell command template for each task (supports {task_id}, {task_title}, {workspace})",
    )
    parser.add_argument(
        "--backoff",
        default="60,180,300,600",
        help="Comma-separated quota backoff wait seconds (default: 60,180,300,600)",
    )
    parser.add_argument("--max-quota-retries", type=int, default=12, help="Max consecutive quota waits before stopping")
    parser.add_argument("--max-tasks", type=int, default=20, help="Max tasks to execute in one runner session")
    parser.add_argument("--max-task-failures", type=int, default=3, help="Max consecutive non-quota failures")
    parser.add_argument("--task-timeout", type=int, default=1200, help="Per-task timeout in seconds")
    args = parser.parse_args(argv)

    schedule = [max(1, int(x.strip())) for x in args.backoff.split(",") if x.strip()]
    if not schedule:
        schedule = [60, 180, 300, 600]

    try:
        result = run_autonomous_loop(
            Path(args.target),
            cmd_template=args.cmd,
            backoff_schedule=schedule,
            max_quota_retries=args.max_quota_retries,
            max_tasks=args.max_tasks,
            max_task_failures=args.max_task_failures,
            task_timeout_seconds=args.task_timeout,
        )
    except Exception as exc:
        sys.stderr.write(f"Runner error: {exc}\n")
        return 2

    sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=True) + "\n")
    return 0 if result.get("status") in ("completed", "max_tasks_reached") else 1


if __name__ == "__main__":
    raise SystemExit(main())
