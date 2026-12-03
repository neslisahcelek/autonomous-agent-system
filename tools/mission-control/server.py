"""Zero-dependency, loopback-only, Zero-Trust Agent Mission Control v2 server.

Features:
- Multi-project monitoring (`--project` repeatable or `--projects-config <json>`)
- Individual per-agent & subagent telemetry (`agents` map from loop_state.json)
- Optional remote Emergency Stop / Resume (`--enable-control`), writing
  `.autonomous-state/emergency_stop.flag` so PreToolUse & PreInvocation halt immediately
- Python 3.11+ stdlib only (zero external packages), safe under `python -I -B -X utf8`
- Strictly binds to `127.0.0.1` only (use Tailscale Serve for private mobile HTTPS)
- Strict `Host` + `Sec-Fetch-Site` Fetch Metadata + custom-header CSRF protection
- Enforced CSP (`require-trusted-types-for 'script'`, `img-src 'none'`, `frame-ancestors 'none'`)
"""

from __future__ import annotations

import argparse
import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse


SCRIPT_DIR = Path(__file__).resolve().parent
STATIC_DIR = SCRIPT_DIR / "static"
REPO_ROOT = SCRIPT_DIR.parent.parent
COMMON_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "common.py"
POLICY_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "policy.json"
STUDIO_ADDON_PATH = SCRIPT_DIR / "studio_addon.py"

MAX_TEXT_READ_BYTES = 128 * 1024
MAX_AUDIT_TAIL_LINES = 120
MAX_CONTROL_BODY_BYTES = 4096
ACTIVE_AGENT_WINDOW_SEC = 90.0
RECENT_RUNTIME_WINDOW_SEC = 12 * 3600.0
MAX_TRANSCRIPT_TAIL_BYTES = 256 * 1024
MAX_TASK_LOG_TAIL_BYTES = 8 * 1024
MEDIA_STREAM_CHUNK_BYTES = 64 * 1024

ALLOWED_HOST_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::\d{1,5})?$"
)


def _load_common() -> Any:
    spec = importlib.util.spec_from_file_location("_autonomous_core_common_mc", str(COMMON_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load shared security helpers: {COMMON_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_studio_addon(common_mod: Any) -> Any:
    spec = importlib.util.spec_from_file_location("_autonomous_core_studio_addon", str(STUDIO_ADDON_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load studio add-on module: {STUDIO_ADDON_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.bind_common(common_mod)
    return mod


COMMON = _load_common()
STUDIO = _load_studio_addon(COMMON)
STUDIO_JOB_LOG_MAX_LINES = STUDIO.STUDIO_JOB_LOG_MAX_LINES
STAGING_MEDIA_TYPES = STUDIO.STAGING_MEDIA_TYPES
STUDIO_ALLOWED_UPLOAD_CONTENT_TYPES = STUDIO.STUDIO_ALLOWED_UPLOAD_CONTENT_TYPES
ALLOWED_PUBLISH_PLATFORMS = STUDIO.ALLOWED_PUBLISH_PLATFORMS
MAX_VOICE_UPLOAD_BYTES = STUDIO.MAX_VOICE_UPLOAD_BYTES
_run_studio_job_thread = STUDIO.run_studio_job_thread
resolve_staging_media_path = STUDIO.resolve_staging_media_path
write_staging_approval_ticket = STUDIO.write_staging_approval_ticket
save_studio_voice_sample = STUDIO.save_studio_voice_sample
save_studio_hf_token = STUDIO.save_studio_hf_token
start_studio_generate_job = STUDIO.start_studio_generate_job

_RUNTIME_CACHE_LOCK = threading.Lock()
_RUNTIME_SESSION_CACHE: dict[str, tuple[tuple[Any, ...], dict[str, Any]]] = {}


def normalize_allowed_hosts(raw_hosts: list[str] | None) -> frozenset[str]:
    """Validate explicit proxy/Tailscale hostnames (rejects wildcards and invalid hosts)."""
    validated: set[str] = set()
    for raw in raw_hosts or []:
        candidate = raw.strip().lower()
        if not candidate or "*" in candidate or not ALLOWED_HOST_PATTERN.fullmatch(candidate):
            raise ValueError(f"Invalid --allowed-host value `{raw}`: wildcards and malformed hosts are rejected.")
        validated.add(candidate)
        if ":" not in candidate:
            validated.add(f"{candidate}:443")
    return frozenset(validated)


def _slugify(name: str, existing: set[str]) -> str:
    base = re.sub(r"[^a-z0-9-]+", "-", name.strip().lower()).strip("-") or "project"
    slug = base
    idx = 2
    while slug in existing:
        slug = f"{base}-{idx}"
        idx += 1
    existing.add(slug)
    return slug


def resolve_project_registry(
    raw_projects: list[str] | None = None,
    config_path: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Build an immutable allowlisted map of `{project_id: {id, name, path}}`."""
    entries: list[tuple[str, Path]] = []

    if config_path:
        cfg_file = Path(config_path).resolve()
        if not cfg_file.is_file():
            raise ValueError(f"Projects config file not found: {cfg_file}")
        raw_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        items = raw_cfg.get("projects") if isinstance(raw_cfg, dict) else raw_cfg
        if not isinstance(items, list):
            raise ValueError("Projects config must contain a list of projects.")
        for item in items:
            if isinstance(item, str):
                p = Path(item).resolve()
                entries.append((p.name, p))
            elif isinstance(item, dict) and isinstance(item.get("path"), str):
                p = Path(item["path"]).resolve()
                entries.append((str(item.get("name") or p.name), p))

    for raw in raw_projects or []:
        if "=" in raw and not Path(raw).exists():
            label, path_str = raw.split("=", 1)
            p = Path(path_str.strip()).resolve()
            entries.append((label.strip() or p.name, p))
        else:
            p = Path(raw).resolve()
            entries.append((p.name, p))

    if not entries:
        p = Path(".").resolve()
        entries.append((p.name, p))

    registry: dict[str, dict[str, Any]] = {}
    used_ids: set[str] = set()
    for name, path_obj in entries:
        if not path_obj.is_dir():
            raise ValueError(f"Project directory does not exist: {path_obj}")
        pid = _slugify(name, used_ids)
        registry[pid] = {
            "id": pid,
            "name": name,
            "path": Path(os.path.realpath(str(path_obj))),
        }
    return registry


def _safe_read_text(path: Path, max_bytes: int = MAX_TEXT_READ_BYTES) -> str | None:
    if not path.is_file():
        return None
    try:
        raw = path.read_bytes()[:max_bytes]
        text = raw.decode("utf-8", errors="replace")
        return COMMON.redact_secrets(text)
    except OSError:
        return None


def _parse_decisions_table(md_text: str | None) -> list[dict[str, str]]:
    if not md_text:
        return []
    rows: list[dict[str, str]] = []
    for line in md_text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|") or not stripped.endswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 4:
            continue
        if all(re.fullmatch(r":?-+:?", c) for c in cells):
            continue
        if cells[0].lower() in ("date", "tarih") and cells[1].lower() in ("decision id", "karar id", "id"):
            continue
        rows.append(
            {
                "date": cells[0],
                "id": cells[1],
                "topic": cells[2],
                "decision": cells[3],
                "rationale": cells[4] if len(cells) > 4 else "",
            }
        )
    return rows


def _read_audit_tail(project_root: Path, limit: int = MAX_AUDIT_TAIL_LINES) -> list[dict[str, Any]]:
    audit_path = project_root / COMMON.STATE_DIR_NAME / COMMON.AUDIT_LOG_NAME
    if not audit_path.is_file():
        return []
    try:
        lines = audit_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    entries: list[dict[str, Any]] = []
    for raw_line in lines[-limit:]:
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            obj = json.loads(raw_line)
            if isinstance(obj, dict):
                obj["summary"] = COMMON.redact_secrets(str(obj.get("summary", "")))[:200]
                obj["error"] = COMMON.redact_secrets(str(obj.get("error", "")))[:200]
                obj["agentRole"] = str(obj.get("agentRole") or "primary")
                if obj.get("activeSkill"):
                    obj["activeSkill"] = COMMON.redact_secrets(str(obj.get("activeSkill")))[:64]
                if obj.get("skillTrigger"):
                    obj["skillTrigger"] = str(obj.get("skillTrigger"))[:32]
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    entries.reverse()
    return entries


def _read_papercuts(project_root: Path, limit: int = 80) -> list[dict[str, Any]]:
    raw = _safe_read_text(project_root / ".agent-state" / COMMON.PAPERCUTS_LOG_NAME)
    if not raw:
        return []
    items: list[dict[str, Any]] = []
    for line in raw.splitlines()[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        items.append(
            {
                "timestamp": str(obj.get("timestamp") or "")[:40],
                "skill": COMMON.redact_secrets(str(obj.get("skill") or "general"))[:64],
                "symptom": COMMON.redact_secrets(str(obj.get("symptom") or ""))[:240],
                "tried": COMMON.redact_secrets(str(obj.get("tried") or ""))[:240],
                "expected": COMMON.redact_secrets(str(obj.get("expected") or ""))[:240],
                "actual": COMMON.redact_secrets(str(obj.get("actual") or ""))[:240],
                "suggested_fix": COMMON.redact_secrets(str(obj.get("suggested_fix") or ""))[:300],
            }
        )
    items.reverse()
    return items


def _load_loop_state_raw(project_root: Path) -> dict[str, Any]:
    loop_raw = _safe_read_text(project_root / COMMON.STATE_DIR_NAME / COMMON.LOOP_STATE_NAME)
    if not loop_raw:
        return {}
    try:
        parsed = json.loads(loop_raw)
        return parsed if isinstance(parsed, dict) else {"tripped": True, "tripReason": "Invalid loop_state.json"}
    except json.JSONDecodeError:
        return {"tripped": True, "tripReason": "Corrupt loop_state.json"}


def _read_git_summary(project_root: Path) -> dict[str, Any]:
    """Read-only git branch, changed files, and recent commits (secret-redacted, 2s cap)."""
    summary: dict[str, Any] = {"available": False, "branch": "", "changedFiles": [], "recentCommits": []}
    if not (project_root / ".git").exists():
        return summary
    try:
        br = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if br.returncode == 0:
            summary["available"] = True
            summary["branch"] = br.stdout.strip()[:80]
        st = subprocess.run(
            ["git", "status", "--short"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if st.returncode == 0:
            summary["changedFiles"] = [
                COMMON.redact_secrets(line.rstrip())[:180]
                for line in st.stdout.splitlines()[:40]
                if line.strip()
            ]
        lg = subprocess.run(
            ["git", "log", "-n", "6", "--oneline"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if lg.returncode == 0:
            summary["recentCommits"] = [
                COMMON.redact_secrets(line.strip())[:180]
                for line in lg.stdout.splitlines()[:6]
                if line.strip()
            ]
    except (OSError, subprocess.SubprocessError):
        pass
    return summary


def _read_skill_candidates(project_root: Path) -> dict[str, Any]:
    raw = _safe_read_text(project_root / ".agent-state" / "skill-candidates.json")
    if not raw:
        return {"pending": [], "pendingCount": 0, "skippedCount": 0, "updatedAt": ""}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"pending": [], "pendingCount": 0, "skippedCount": 0, "updatedAt": ""}
    if not isinstance(data, dict):
        return {"pending": [], "pendingCount": 0, "skippedCount": 0, "updatedAt": ""}
    cands = data.get("candidates") if isinstance(data.get("candidates"), dict) else {}
    pending: list[dict[str, Any]] = []
    for item in cands.values():
        if not isinstance(item, dict) or item.get("status") != "pending":
            continue
        pending.append(
            {
                "id": str(item.get("id") or "")[:40],
                "source": str(item.get("source") or "audit_error")[:24],
                "toolName": str(item.get("toolName") or "")[:40],
                "seenCount": int(item.get("seenCount", 0) or 0),
                "sampleError": COMMON.redact_secrets(str(item.get("sampleError") or ""))[:200],
                "sampleSummary": COMMON.redact_secrets(str(item.get("sampleSummary") or ""))[:180],
                "lastSeen": str(item.get("lastSeen") or "")[:40],
            }
        )
    pending.sort(key=lambda c: -int(c.get("seenCount", 0)))
    skipped = data.get("skippedIds") if isinstance(data.get("skippedIds"), list) else []
    return {
        "pending": pending[:20],
        "pendingCount": len(pending),
        "skippedCount": len(skipped),
        "updatedAt": str(data.get("updatedAt") or "")[:40],
    }


def _read_runner_state(project_root: Path, loop_state: dict[str, Any], now_ts: float) -> dict[str, Any]:
    runner_raw = _safe_read_text(project_root / COMMON.STATE_DIR_NAME / "runner_state.json")
    runner: dict[str, Any] = {}
    if runner_raw:
        try:
            parsed = json.loads(runner_raw)
            if isinstance(parsed, dict):
                runner = parsed
        except json.JSONDecodeError:
            pass

    hook_quota_paused = bool(loop_state.get("quotaPaused", False))
    hook_resume_after = float(loop_state.get("quotaResumeAfter", 0) or 0)
    runner_status = str(runner.get("status") or ("waiting_quota" if hook_quota_paused else "idle"))
    resume_at = float(runner.get("quotaResumeAt", 0) or hook_resume_after or 0)
    remaining_sec = int(max(0, resume_at - now_ts)) if resume_at > now_ts else 0
    waiting_quota = runner_status == "waiting_quota" or (hook_quota_paused and remaining_sec > 0)

    return {
        "status": "waiting_quota" if waiting_quota else runner_status,
        "waitingQuota": waiting_quota,
        "currentTaskId": str(runner.get("currentTaskId") or "")[:40],
        "currentTaskTitle": COMMON.redact_secrets(str(runner.get("currentTaskTitle") or ""))[:140],
        "completedRuns": int(runner.get("completedRuns", 0) or 0),
        "quotaRetryCount": int(runner.get("quotaRetryCount", loop_state.get("quotaRetryCount", 0)) or 0),
        "quotaRemainingSeconds": remaining_sec,
        "lastError": COMMON.redact_secrets(str(runner.get("lastError") or loop_state.get("quotaReason") or ""))[:200],
        "updatedAt": str(runner.get("updatedAt") or "")[:40],
    }


def _parse_iso_ts(raw_ts: Any) -> float:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return 0.0
    text = raw_ts.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.datetime.fromisoformat(text).timestamp()
    except ValueError:
        return 0.0


def _decode_tool_arg(value: Any) -> Any:
    if isinstance(value, str):
        stripped = value.strip()
        if (stripped.startswith('"') and stripped.endswith('"')) or (
            stripped.startswith("[") and stripped.endswith("]")
        ) or (stripped.startswith("{") and stripped.endswith("}")):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                if len(stripped) >= 2 and stripped.startswith('"') and stripped.endswith('"'):
                    return stripped[1:-1]
                return value
        if stripped in ("true", "false"):
            return stripped == "true"
        if stripped.isdigit():
            try:
                return int(stripped)
            except ValueError:
                pass
    return value


def _decode_args_dict(raw_args: Any) -> dict[str, Any]:
    if not isinstance(raw_args, dict):
        return {}
    return {str(k): _decode_tool_arg(v) for k, v in raw_args.items()}


def _normalize_path_str(raw_path: str) -> str:
    norm = raw_path.strip().replace("\\", "/")
    if norm.startswith("file:///"):
        parsed = unquote(urlparse(norm).path or "")
        if len(parsed) >= 3 and parsed[0] == "/" and parsed[2] == ":":
            parsed = parsed[1:]
        norm = parsed
    if len(norm) >= 2 and norm[1] == ":":
        norm = norm[0].lower() + norm[1:]
    return norm.rstrip("/")


def _shorten_path_for_display(raw_path: str, project_root_norm: str = "") -> str:
    norm = _normalize_path_str(raw_path)
    if project_root_norm and norm.lower().startswith(project_root_norm.lower() + "/"):
        return norm[len(project_root_norm) + 1 :]
    parts = [p for p in norm.split("/") if p]
    if len(parts) <= 3:
        return "/".join(parts) or raw_path
    return ".../" + "/".join(parts[-3:])


def _summarize_runtime_tool(tool_name: str, args: dict[str, Any], project_root_norm: str = "") -> str:
    low = tool_name.lower()
    if low in ("run_command", "bash", "execute_command", "shell"):
        summary = str(args.get("toolSummary") or "").strip()
        cmd = str(args.get("CommandLine") or args.get("command") or "").strip()
        cmd_clean = re.sub(r"^\s*Set-Location\s+['\"][^'\"]+['\"]\s*;\s*", "", cmd, flags=re.IGNORECASE)
        if summary and cmd_clean:
            text = f"{summary}: {cmd_clean}"
        else:
            text = summary or cmd_clean or "komut"
        return COMMON.redact_secrets(text)[:140]
    for key in ("Path", "path", "TargetFile", "AbsolutePath", "file_path", "DirectoryPath"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return COMMON.redact_secrets(_shorten_path_for_display(val, project_root_norm))[:140]
    if low == "invoke_subagent":
        role = str(args.get("Role") or "")
        tname = str(args.get("TypeName") or "")
        return COMMON.redact_secrets(f"{role} ({tname})".strip())[:140]
    if low == "send_message":
        rec = str(args.get("Recipient") or "")[:8]
        return f"Mesaj -> {rec}" if rec else "Mesaj gönder"
    if low == "search_web":
        return COMMON.redact_secrets(str(args.get("query") or "Web araması"))[:140]
    if low == "call_mcp_tool":
        return COMMON.redact_secrets(f"{args.get('ServerName', '')}/{args.get('ToolName', '')}".strip("/"))[:140]
    keys = sorted(str(k) for k in args.keys())[:6]
    return f"arg_keys={','.join(keys)}" if keys else tool_name


def _read_tail_lines(path: Path, max_bytes: int) -> list[str]:
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                raw = fh.read()
                # Drop potentially truncated first partial line
                nl = raw.find(b"\n")
                if nl >= 0:
                    raw = raw[nl + 1 :]
            else:
                raw = fh.read()
        return raw.decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _read_head_lines(path: Path, max_bytes: int = 16384, max_lines: int = 12) -> list[str]:
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes)
        return raw.decode("utf-8", errors="replace").splitlines()[:max_lines]
    except OSError:
        return []


def _clean_user_request_text(raw_text: str) -> str:
    cleaned = re.sub(r"</?USER_REQUEST>", "", raw_text or "", flags=re.IGNORECASE)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return COMMON.redact_secrets(cleaned)[:220]


def _parse_task_md_steps(task_md_path: Path) -> list[dict[str, str]]:
    text = _safe_read_text(task_md_path, max_bytes=16384)
    if not text:
        return []
    steps: list[dict[str, str]] = []
    for line in text.splitlines():
        m = re.match(r"^\s*[-*]\s*\[([ xX/!-])\]\s+(.+)$", line)
        if not m:
            continue
        mark = m.group(1)
        title = COMMON.redact_secrets(m.group(2).strip())[:100]
        if mark in ("x", "X"):
            st = "done"
        elif mark == "/":
            st = "in_progress"
        elif mark == "!":
            st = "failed"
        elif mark == "-":
            st = "skipped"
        else:
            st = "pending"
        steps.append({"title": title, "status": st})
    return steps[-12:]


def _match_project_for_session(
    path_hints: list[str],
    project_registry: dict[str, dict[str, Any]],
) -> tuple[str, str]:
    """Match normalized path hints (newest-first) against registered projects."""
    normalized_projects: list[tuple[str, str]] = []
    for pid, meta in project_registry.items():
        pnorm = _normalize_path_str(str(meta["path"]))
        normalized_projects.append((pid, pnorm))
    normalized_projects.sort(key=lambda item: len(item[1]), reverse=True)

    for hint in path_hints:
        h_norm = _normalize_path_str(hint)
        h_low = h_norm.lower()
        for pid, pnorm in normalized_projects:
            p_low = pnorm.lower()
            if p_low and p_low in h_low:
                return pid, str(project_registry[pid]["path"])

    # Fallback: return the most recent path/workspace folder name for display
    for hint in path_hints:
        h_norm = _normalize_path_str(hint)
        if "/" in h_norm:
            return "", h_norm
    return "", ""


def _parse_runtime_session(
    conv_dir: Path,
    project_registry: dict[str, dict[str, Any]],
    now_ts: float,
) -> dict[str, Any] | None:
    """Extract secret-redacted live operational telemetry from an Antigravity brain directory."""
    transcript_path = conv_dir / ".system_generated" / "logs" / "transcript.jsonl"
    if not transcript_path.is_file() or _is_reparse_or_symlink(transcript_path):
        return None
    try:
        tr_stat = transcript_path.stat()
        transcript_mtime = tr_stat.st_mtime
        transcript_mtime_ns = tr_stat.st_mtime_ns
        transcript_size = tr_stat.st_size
    except OSError:
        return None

    tasks_dir = conv_dir / ".system_generated" / "tasks"
    latest_task_mtime = 0.0
    latest_task_mtime_ns = 0
    if tasks_dir.is_dir() and not _is_reparse_or_symlink(tasks_dir):
        try:
            for tf in tasks_dir.iterdir():
                if tf.is_file() and tf.suffix == ".log":
                    st = tf.stat()
                    latest_task_mtime = max(latest_task_mtime, st.st_mtime)
                    latest_task_mtime_ns = max(latest_task_mtime_ns, st.st_mtime_ns)
        except OSError:
            pass

    effective_mtime = max(transcript_mtime, latest_task_mtime)
    if (now_ts - effective_mtime) > RECENT_RUNTIME_WINDOW_SEC:
        return None

    subagents_dir = conv_dir / ".system_generated" / "subagents"
    sub_dir_mtime_ns = 0
    if subagents_dir.is_dir() and not _is_reparse_or_symlink(subagents_dir):
        try:
            sub_dir_mtime_ns = subagents_dir.stat().st_mtime_ns
        except OSError:
            pass
    cache_key = str(conv_dir)
    cache_sig = (
        transcript_mtime_ns,
        transcript_size,
        latest_task_mtime_ns,
        sub_dir_mtime_ns,
        tuple((pid, str(meta.get("path"))) for pid, meta in project_registry.items()),
    )
    with _RUNTIME_CACHE_LOCK:
        cached_entry = _RUNTIME_SESSION_CACHE.get(cache_key)
        if cached_entry is not None and cached_entry[0] == cache_sig:
            cached_copy = dict(cached_entry[1])
            cached_copy["status"] = (
                "active"
                if (cached_copy.get("activeTasks") or (now_ts - float(cached_copy.get("updatedAt") or 0)) <= ACTIVE_AGENT_WINDOW_SEC)
                else "idle"
            )
            return cached_copy

    conv_id = conv_dir.name
    tail_lines = _read_tail_lines(transcript_path, MAX_TRANSCRIPT_TAIL_BYTES)
    head_lines = _read_head_lines(transcript_path) if transcript_path.stat().st_size > MAX_TRANSCRIPT_TAIL_BYTES else []

    user_goal = ""
    current_focus = ""
    steps: list[dict[str, str]] = []
    model = ""
    step_count = 0
    last_activity_at = effective_mtime
    last_assistant_summary = ""
    role = "primary"
    last_status = "ok"
    is_subagent_session = False

    started_tasks: dict[str, dict[str, Any]] = {}
    finished_task_ids: set[str] = set()
    raw_tool_events: list[dict[str, Any]] = []
    path_hints_chronological: list[str] = []
    has_running_step = False
    running_step_ts = 0.0

    for raw in head_lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("type") == "USER_INPUT" and not user_goal:
            user_goal = _clean_user_request_text(str(obj.get("content") or ""))
        if isinstance(obj, dict) and obj.get("type") == "SYSTEM_MESSAGE":
            is_subagent_session = True

    for raw in tail_lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue

        st_idx = obj.get("step_index")
        if isinstance(st_idx, int):
            step_count = max(step_count, st_idx + 1)

        ts = _parse_iso_ts(obj.get("created_at"))
        if ts > 0:
            last_activity_at = max(last_activity_at, ts)

        ev_type = str(obj.get("type") or "")
        ev_status = str(obj.get("status") or "")
        ev_content = str(obj.get("content") or "")

        if ev_type == "USER_INPUT":
            cleaned_req = _clean_user_request_text(ev_content)
            if cleaned_req:
                user_goal = cleaned_req
            path_hints_chronological.append(ev_content[:400])
        elif ev_type == "SYSTEM_MESSAGE":
            if st_idx == 0:
                is_subagent_session = True
            for m in re.finditer(r'Task id "([^"]+)" finished with result:', ev_content):
                finished_task_ids.add(m.group(1))
            for m in re.finditer(r"sender=([^\s]+/task-\d+)", ev_content):
                finished_task_ids.add(m.group(1))
        elif ev_type == "GENERIC":
            if ev_status == "ERROR":
                last_status = "error"
            elif ev_status == "DONE":
                last_status = "ok"
            if ev_status == "RUNNING":
                has_running_step = True
                running_step_ts = max(running_step_ts, ts or effective_mtime)
                m_tid = re.search(r"Tool is running as a background task with task id:\s*([^\s]+)", ev_content)
                if m_tid:
                    tid = m_tid.group(1).strip()
                    m_desc = re.search(r"Task Description:\s*(.+?)(?:\nTask logs are available at:|\nLog output:|$)", ev_content, re.DOTALL)
                    desc = COMMON.redact_secrets(re.sub(r"\s+", " ", m_desc.group(1)).strip())[:180] if m_desc else ""
                    started_tasks[tid] = {
                        "taskId": tid,
                        "description": desc,
                        "startedAt": ts or effective_mtime,
                    }
                    if desc:
                        path_hints_chronological.append(desc)
            else:
                has_running_step = False

            if "Completed At:" in ev_content and "Command exited with code" in ev_content:
                last_status = "error" if "Command exited with code 0" not in ev_content else "ok"

        elif ev_type == "PLANNER_RESPONSE":
            if obj.get("model"):
                model = str(obj.get("model"))
            if ev_content.strip():
                last_assistant_summary = COMMON.redact_secrets(re.sub(r"\s+", " ", ev_content).strip())[:240]
            tcs = obj.get("tool_calls")
            if isinstance(tcs, list):
                for tc in tcs:
                    if not isinstance(tc, dict):
                        continue
                    tname = str(tc.get("name") or "")
                    targs = _decode_args_dict(tc.get("args"))
                    if tname == "update_focus":
                        f_val = str(targs.get("focus") or "").strip()
                        if f_val:
                            current_focus = COMMON.redact_secrets(f_val)[:180]
                    elif tname == "update_steps":
                        raw_steps = targs.get("steps")
                        if isinstance(raw_steps, list):
                            parsed_steps: list[dict[str, str]] = []
                            for item in raw_steps[:12]:
                                if isinstance(item, dict) and item.get("title"):
                                    parsed_steps.append(
                                        {
                                            "title": COMMON.redact_secrets(str(item["title"]))[:100],
                                            "status": str(item.get("status") or "pending"),
                                        }
                                    )
                            if parsed_steps:
                                steps = parsed_steps
                    else:
                        for arg_k in ("Path", "path", "TargetFile", "AbsolutePath", "file_path", "DirectoryPath", "Cwd", "CommandLine", "command"):
                            av = targs.get(arg_k)
                            if isinstance(av, str) and av.strip():
                                path_hints_chronological.append(av[:300])
                        raw_tool_events.append(
                            {
                                "timestamp": str(obj.get("created_at") or ""),
                                "toolName": tname,
                                "args": targs,
                            }
                        )

    if not steps and (conv_dir / "task.md").is_file():
        steps = _parse_task_md_steps(conv_dir / "task.md")

    # Collect subagent metadata
    subagents_dir = conv_dir / ".system_generated" / "subagents"
    subagents: list[dict[str, Any]] = []
    workspace_uris: list[str] = []
    if subagents_dir.is_dir() and not _is_reparse_or_symlink(subagents_dir):
        try:
            sub_files = sorted(subagents_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            sub_files = []
        for sf in sub_files[:12]:
            if not sf.is_file() or sf.suffix != ".json" or _is_reparse_or_symlink(sf):
                continue
            raw_sf = _safe_read_text(sf, max_bytes=8192)
            if not raw_sf:
                continue
            try:
                s_obj = json.loads(raw_sf)
            except json.JSONDecodeError:
                continue
            if not isinstance(s_obj, dict):
                continue
            desc = s_obj.get("subagentDescriptor") if isinstance(s_obj.get("subagentDescriptor"), dict) else {}
            ws_list = s_obj.get("workspaceUris") if isinstance(s_obj.get("workspaceUris"), list) else []
            for w in ws_list:
                if isinstance(w, str):
                    workspace_uris.append(w)
            sub_id = str(s_obj.get("conversationId") or sf.stem)
            sub_state = str(s_obj.get("state") or "UNKNOWN")
            subagents.append(
                {
                    "conversationId": sub_id,
                    "typeName": str(desc.get("typeName") or "subagent"),
                    "role": COMMON.redact_secrets(str(desc.get("role") or "subagent"))[:80],
                    "state": sub_state,
                    "spawnStepIndex": int(s_obj.get("spawnStepIndex") or 0),
                }
            )

    hints_newest_first = list(reversed(path_hints_chronological)) + workspace_uris
    matched_project_id, matched_workspace = _match_project_for_session(hints_newest_first, project_registry)
    matched_root_norm = _normalize_path_str(matched_workspace) if matched_workspace else ""

    # Active background tasks (running and not yet notified finished)
    active_tasks: list[dict[str, Any]] = []
    for tid, tinfo in started_tasks.items():
        if tid in finished_task_ids:
            continue
        # Only treat as active if started/updated within last 45 minutes
        task_short = tid.split("/")[-1]
        log_file = tasks_dir / f"{task_short}.log"
        log_mtime = tinfo.get("startedAt", 0.0)
        log_tail = ""
        if log_file.is_file() and not _is_reparse_or_symlink(log_file):
            try:
                log_mtime = max(log_mtime, log_file.stat().st_mtime)
            except OSError:
                pass
            tail_log_lines = [ln.strip() for ln in _read_tail_lines(log_file, MAX_TASK_LOG_TAIL_BYTES) if ln.strip()]
            log_tail = COMMON.redact_secrets("\n".join(tail_log_lines[-6:]))[:420]
        if (now_ts - log_mtime) <= 2700.0:
            active_tasks.append(
                {
                    "taskId": task_short,
                    "description": tinfo.get("description", ""),
                    "startedAt": tinfo.get("startedAt", 0.0),
                    "updatedAt": log_mtime,
                    "logTail": log_tail,
                }
            )
            last_activity_at = max(last_activity_at, log_mtime)

    recent_tools: list[dict[str, str]] = []
    for ev in raw_tool_events[-10:]:
        recent_tools.append(
            {
                "timestamp": ev["timestamp"],
                "toolName": ev["toolName"],
                "summary": _summarize_runtime_tool(ev["toolName"], ev["args"], matched_root_norm),
            }
        )
    recent_tools.reverse()

    last_tool = recent_tools[0]["toolName"] if recent_tools else ("update_focus" if current_focus else "—")
    last_summary = recent_tools[0]["summary"] if recent_tools else (current_focus or last_assistant_summary)

    if active_tasks or (has_running_step and (now_ts - running_step_ts) <= 900.0):
        status = "active"
    elif (now_ts - last_activity_at) <= ACTIVE_AGENT_WINDOW_SEC:
        status = "active"
    else:
        status = "idle"

    if is_subagent_session and role == "primary":
        role = "subagent"

    session_obj = {
        "conversationId": conv_id,
        "role": role,
        "source": "runtime",
        "model": model,
        "stepCount": step_count,
        "lastUserInput": user_goal,
        "currentFocus": current_focus,
        "steps": steps,
        "lastAssistantSummary": last_assistant_summary,
        "activeTasks": active_tasks,
        "recentTools": recent_tools,
        "subagents": subagents,
        "isSubagentSession": is_subagent_session,
        "matchedProjectId": matched_project_id,
        "matchedWorkspace": matched_workspace,
        "status": status,
        "lastTool": last_tool,
        "lastSummary": last_summary[:160],
        "lastStatus": last_status,
        "totalCalls": len(raw_tool_events),
        "callsLastMinute": 0,
        "consecutiveErrors": 0,
        "tripped": False,
        "tripReason": "",
        "updatedAt": last_activity_at,
    }
    with _RUNTIME_CACHE_LOCK:
        if len(_RUNTIME_SESSION_CACHE) >= 64:
            oldest_key = next(iter(_RUNTIME_SESSION_CACHE))
            _RUNTIME_SESSION_CACHE.pop(oldest_key, None)
        _RUNTIME_SESSION_CACHE[cache_key] = (cache_sig, dict(session_obj))
    return session_obj


def _collect_runtime_sessions(
    brain_dir: Path | None,
    project_registry: dict[str, dict[str, Any]],
    now_ts: float,
) -> dict[str, dict[str, Any]]:
    """Discover active and recent Antigravity agent sessions under `brain_dir`."""
    if brain_dir is None or not brain_dir.is_dir() or _is_reparse_or_symlink(brain_dir):
        return {}
    candidates: list[tuple[float, Path]] = []
    try:
        for child in brain_dir.iterdir():
            if not child.is_dir() or child.name.startswith(".") or _is_reparse_or_symlink(child):
                continue
            tpath = child / ".system_generated" / "logs" / "transcript.jsonl"
            if not tpath.is_file():
                continue
            try:
                mtime = tpath.stat().st_mtime
            except OSError:
                continue
            if (now_ts - mtime) <= RECENT_RUNTIME_WINDOW_SEC:
                candidates.append((mtime, child))
    except OSError:
        return {}

    candidates.sort(key=lambda item: item[0], reverse=True)
    sessions: dict[str, dict[str, Any]] = {}
    for _, conv_dir in candidates[:20]:
        parsed = _parse_runtime_session(conv_dir, project_registry, now_ts)
        if parsed is not None:
            sessions[parsed["conversationId"]] = parsed

    # Enrich subagent entries with live details from their own runtime session when present
    for sess in sessions.values():
        enriched_subs: list[dict[str, Any]] = []
        for sub in sess.get("subagents", []):
            sub_rt = sessions.get(sub["conversationId"])
            enriched = dict(sub)
            if sub_rt:
                enriched["status"] = sub_rt.get("status", "idle")
                enriched["currentFocus"] = sub_rt.get("currentFocus", "")
                enriched["lastTool"] = sub_rt.get("lastTool", "—")
                enriched["lastSummary"] = sub_rt.get("lastAssistantSummary") or sub_rt.get("lastSummary", "")
                enriched["updatedAt"] = sub_rt.get("updatedAt", 0)
                enriched["model"] = sub_rt.get("model", "")
            enriched_subs.append(enriched)
        enriched_subs.sort(
            key=lambda s: (
                s.get("status") != "active",
                -float(s.get("updatedAt") or 0),
                -int(s.get("spawnStepIndex") or 0),
            )
        )
        sess["subagents"] = enriched_subs
    return sessions


def _extract_agents_list(
    loop_state: dict[str, Any],
    emergency_stop: dict[str, Any] | None,
    now_ts: float,
    runtime_sessions: dict[str, dict[str, Any]] | None = None,
    project_id: str = "",
) -> list[dict[str, Any]]:
    raw_agents = loop_state.get("agents")
    buckets: list[dict[str, Any]] = []
    if isinstance(raw_agents, dict) and raw_agents:
        for item in raw_agents.values():
            if isinstance(item, dict):
                buckets.append(item)
    elif loop_state.get("conversationId") or loop_state.get("totalCalls") or loop_state.get("recentCallTimestamps"):
        buckets.append(loop_state)

    merged: dict[str, dict[str, Any]] = {}
    for b in buckets:
        conv_id = str(b.get("conversationId") or "default")
        updated_at = b.get("updatedAt")
        recent_calls = [
            t
            for t in b.get("recentCallTimestamps", [])
            if isinstance(t, (int, float)) and (now_ts - t) <= 60.0
        ]
        is_tripped = bool(b.get("tripped", False))
        if emergency_stop is not None:
            status = "stopped"
        elif is_tripped:
            status = "tripped"
        elif isinstance(updated_at, (int, float)) and (now_ts - updated_at) <= ACTIVE_AGENT_WINDOW_SEC:
            status = "active"
        else:
            status = "idle"

        merged[conv_id] = {
            "conversationId": conv_id,
            "role": str(b.get("role") or "primary"),
            "source": "hooks",
            "model": "",
            "stepCount": 0,
            "lastUserInput": COMMON.redact_secrets(str(b.get("lastUserInput") or ""))[:220],
            "currentFocus": "",
            "steps": [],
            "lastAssistantSummary": "",
            "activeTasks": [],
            "recentTools": [],
            "subagents": [],
            "matchedProjectId": project_id,
            "matchedWorkspace": "",
            "status": status,
            "lastTool": str(b.get("lastTool") or "—"),
            "lastSummary": COMMON.redact_secrets(str(b.get("lastSummary") or ""))[:160],
            "lastStatus": str(b.get("lastStatus") or "ok"),
            "totalCalls": int(b.get("totalCalls", 0) or 0),
            "callsLastMinute": len(recent_calls),
            "consecutiveErrors": int(b.get("consecutiveErrors", 0) or 0),
            "tripped": is_tripped,
            "tripReason": str(b.get("tripReason") or ""),
            "lastSkill": str(b.get("lastSkill") or ""),
            "skillInvocations": b.get("skillInvocations") if isinstance(b.get("skillInvocations"), dict) else {},
            "updatedAt": updated_at if isinstance(updated_at, (int, float)) else 0,
        }

    # Merge matching Antigravity runtime sessions for this project
    child_subagent_ids: set[str] = set()
    if runtime_sessions:
        for rt in runtime_sessions.values():
            if rt.get("matchedProjectId") != project_id:
                continue
            for sub in rt.get("subagents", []):
                if sub.get("conversationId"):
                    child_subagent_ids.add(sub["conversationId"])

        for cid, rt in runtime_sessions.items():
            matches_project = rt.get("matchedProjectId") == project_id
            if not matches_project and cid not in merged:
                continue
            if cid in child_subagent_ids and cid not in merged:
                # Shown nested under its parent agent card to avoid clutter on mobile
                continue
            if cid in merged:
                hook_item = merged[cid]
                hook_item["source"] = "hooks+runtime"
                hook_item["model"] = rt.get("model", "")
                hook_item["stepCount"] = rt.get("stepCount", 0)
                hook_item["currentFocus"] = rt.get("currentFocus", "")
                hook_item["steps"] = rt.get("steps", [])
                hook_item["lastAssistantSummary"] = rt.get("lastAssistantSummary", "")
                hook_item["activeTasks"] = rt.get("activeTasks", [])
                hook_item["recentTools"] = rt.get("recentTools", [])
                hook_item["subagents"] = rt.get("subagents", [])
                if not hook_item["lastUserInput"] and rt.get("lastUserInput"):
                    hook_item["lastUserInput"] = rt["lastUserInput"]
                if rt.get("status") == "active" and hook_item["status"] == "idle":
                    hook_item["status"] = "active"
                hook_item["updatedAt"] = max(float(hook_item["updatedAt"] or 0), float(rt.get("updatedAt") or 0))
            else:
                item = dict(rt)
                if emergency_stop is not None:
                    item["status"] = "stopped"
                merged[cid] = item

    out = list(merged.values())
    out.sort(key=lambda a: (a["status"] != "active", -float(a["updatedAt"] or 0)))
    return out


def _summarize_project_tab(
    pid: str,
    meta: dict[str, Any],
    now_ts: float,
    runtime_sessions: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    root: Path = meta["path"]
    stop_info = COMMON.read_emergency_stop(root)
    loop_state = _load_loop_state_raw(root)
    agents = _extract_agents_list(loop_state, stop_info, now_ts, runtime_sessions=runtime_sessions, project_id=pid)
    active_count = sum(1 for a in agents if a["status"] == "active")
    tripped = bool(loop_state.get("tripped", False)) or any(a["tripped"] for a in agents)
    return {
        "id": pid,
        "name": meta["name"],
        "path": str(root),
        "emergencyStopped": stop_info is not None,
        "tripped": tripped,
        "agentsCount": len(agents),
        "activeAgentsCount": active_count,
    }


def _is_reparse_or_symlink(path_obj: Path) -> bool:
    return COMMON.is_reparse_or_symlink_path(path_obj)


def build_snapshot(
    project_root: Path,
    policy_path: Path = POLICY_PATH,
    project_registry: dict[str, dict[str, Any]] | None = None,
    active_project_id: str | None = None,
    control_enabled: bool = False,
    staging_media_enabled: bool = False,
    studio_enabled: bool = False,
    brain_dir: Path | None = None,
    studio_job: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble a secret-redacted telemetry snapshot for the selected project and tabs."""
    resolved_root = Path(os.path.realpath(str(project_root)))
    try:
        base_policy = COMMON.load_policy(policy_path)
        policy = COMMON.apply_project_policy_override(base_policy, resolved_root)
    except Exception:
        policy = {}

    now_ts = time.time()
    cb_limits = policy.get("circuitBreaker", {})
    agent_state_dir = resolved_root / ".agent-state"
    runtime_state_dir = resolved_root / COMMON.STATE_DIR_NAME

    if project_registry is None:
        project_registry = {
            "default": {"id": "default", "name": resolved_root.name, "path": resolved_root}
        }
        active_project_id = "default"
    elif active_project_id not in project_registry:
        active_project_id = next(iter(project_registry))

    runtime_sessions = _collect_runtime_sessions(brain_dir, project_registry, now_ts)
    projects_summary = [
        _summarize_project_tab(pid, meta, now_ts, runtime_sessions=runtime_sessions)
        for pid, meta in project_registry.items()
    ]

    task_state_raw = _safe_read_text(agent_state_dir / "task_state.json")
    task_state: dict[str, Any] | None = None
    task_state_error: str | None = None
    if task_state_raw is not None:
        try:
            parsed = json.loads(task_state_raw)
            if isinstance(parsed, dict):
                task_state = parsed
            else:
                task_state_error = "task_state.json root is not a JSON object."
        except json.JSONDecodeError as exc:
            task_state_error = f"task_state.json parse error: {exc.msg}"

    decisions_md = _safe_read_text(agent_state_dir / "DECISIONS.md")
    progress_md = _safe_read_text(agent_state_dir / "PROGRESS.md")
    handoff_md = _safe_read_text(agent_state_dir / "HANDOFF.md")

    emergency_stop = COMMON.read_emergency_stop(resolved_root)
    loop_state = _load_loop_state_raw(resolved_root)
    agents = _extract_agents_list(
        loop_state,
        emergency_stop,
        now_ts,
        runtime_sessions=runtime_sessions,
        project_id=active_project_id,
    )

    child_subagent_ids: set[str] = set()
    for sess in runtime_sessions.values():
        for sub in sess.get("subagents", []):
            if sub.get("conversationId"):
                child_subagent_ids.add(sub["conversationId"])

    other_active_agents: list[dict[str, Any]] = []
    for cid, sess in runtime_sessions.items():
        if sess.get("matchedProjectId") == active_project_id:
            continue
        if cid in child_subagent_ids:
            continue
        if sess.get("status") != "active" and not sess.get("activeTasks"):
            continue
        mpid = str(sess.get("matchedProjectId") or "")
        mp_name = project_registry[mpid]["name"] if mpid in project_registry else ""
        ws_raw = str(sess.get("matchedWorkspace") or "")
        ws_label = Path(ws_raw).name if ws_raw else ""
        other_active_agents.append(
            {
                "conversationId": cid,
                "role": sess.get("role", "primary"),
                "model": sess.get("model", ""),
                "status": sess.get("status", "active"),
                "matchedProjectId": mpid,
                "matchedProjectName": mp_name,
                "matchedWorkspaceLabel": ws_label,
                "currentFocus": sess.get("currentFocus", ""),
                "lastTool": sess.get("lastTool", "—"),
                "lastSummary": sess.get("lastSummary", ""),
                "activeTasksCount": len(sess.get("activeTasks", [])),
                "updatedAt": sess.get("updatedAt", 0),
            }
        )
    other_active_agents.sort(key=lambda a: -float(a["updatedAt"] or 0))

    recent_calls = [
        t
        for t in loop_state.get("recentCallTimestamps", [])
        if isinstance(t, (int, float)) and (now_ts - t) <= 60.0
    ]
    started_at = loop_state.get("startedAt")
    elapsed_sec = int(max(0.0, now_ts - started_at)) if isinstance(started_at, (int, float)) else 0

    git_head = COMMON.get_git_head_sha(resolved_root)
    verified_passes = loop_state.get("verifiedPasses", [])
    head_verified = any(
        isinstance(p, dict) and p.get("gitHeadSha") == git_head
        for p in (verified_passes if isinstance(verified_passes, list) else [])
    )

    audit_entries = _read_audit_tail(resolved_root)
    papercuts = _read_papercuts(resolved_root)
    git_summary = _read_git_summary(resolved_root)
    skill_candidates = _read_skill_candidates(resolved_root)
    runner_state = _read_runner_state(resolved_root, loop_state, now_ts)
    staging_items = (
        STUDIO.collect_staging_items(resolved_root, active_project_id)
        if (staging_media_enabled or studio_enabled)
        else []
    )
    studio_status = (
        STUDIO.collect_studio_status(resolved_root, active_job=studio_job)
        if studio_enabled
        else {"available": False}
    )

    return {
        "generatedAt": COMMON.utc_now_iso(),
        "controlEnabled": control_enabled,
        "stagingMediaEnabled": staging_media_enabled,
        "studioEnabled": studio_enabled,
        "runtimeTelemetryEnabled": brain_dir is not None,
        "activeProjectId": active_project_id,
        "projects": projects_summary,
        "projectName": project_registry[active_project_id]["name"],
        "projectPath": str(resolved_root),
        "gitHeadSha": git_head,
        "hasAgentStateDir": agent_state_dir.is_dir(),
        "hasRuntimeStateDir": runtime_state_dir.is_dir(),
        "emergencyStop": emergency_stop or {"active": False, "reason": "", "stoppedAt": ""},
        "agents": agents,
        "otherActiveAgents": other_active_agents,
        "stagingItems": staging_items,
        "studio": studio_status,
        "taskState": task_state,
        "taskStateError": task_state_error,
        "decisions": _parse_decisions_table(decisions_md),
        "decisionsRaw": decisions_md,
        "papercuts": papercuts,
        "gitSummary": git_summary,
        "skillCandidates": skill_candidates,
        "runnerState": runner_state,
        "progressTail": "\n".join((progress_md or "").splitlines()[-60:]) if progress_md else "",
        "handoffRaw": handoff_md or "",
        "telemetry": {
            "tripped": bool(loop_state.get("tripped", False)),
            "tripReason": str(loop_state.get("tripReason", "")),
            "callsLastMinute": len(recent_calls),
            "maxCallsPerMinute": int(cb_limits.get("maxCallsPerMinute", 30)),
            "consecutiveErrors": int(loop_state.get("consecutiveErrors", 0)),
            "maxConsecutiveErrors": int(cb_limits.get("maxConsecutiveErrors", 4)),
            "duplicateReplayCount": int(loop_state.get("duplicateReplayCount", 0)),
            "maxDuplicateMutatingReplays": int(cb_limits.get("maxDuplicateMutatingReplays", 3)),
            "noProgressIterations": int(loop_state.get("noProgressIterations", 0)),
            "maxNoProgressIterations": int(cb_limits.get("maxNoProgressIterations", 5)),
            "elapsedSeconds": elapsed_sec,
            "maxWallClockSeconds": int(cb_limits.get("maxWallClockSeconds", 1200)),
            "stopContinuations": int(loop_state.get("stopContinuations", 0)),
            "maxStopContinuations": int(cb_limits.get("maxStopContinuations", 1)),
            "headVerified": head_verified,
            "verifiedPassesCount": len(verified_passes) if isinstance(verified_passes, list) else 0,
        },
        "auditEntries": audit_entries,
    }


class MissionControlServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        project_root: Path | None = None,
        extra_allowed_hosts: list[str] | None = None,
        project_registry: dict[str, dict[str, Any]] | None = None,
        control_enabled: bool = False,
        staging_media_enabled: bool = False,
        studio_enabled: bool = False,
        cli_projects: list[str] | None = None,
        projects_config_path: str | None = None,
        brain_dir: Path | None = None,
    ) -> None:
        if project_registry is None:
            resolved = Path(os.path.realpath(str(project_root or ".")))
            slug = _slugify(resolved.name, set())
            project_registry = {
                slug: {"id": slug, "name": resolved.name, "path": resolved}
            }
        self._registry_lock = threading.Lock()
        self._cli_projects = list(cli_projects or [])
        self._projects_config_path = Path(projects_config_path).resolve() if projects_config_path else None
        self._projects_config_mtime_ns: int | None = (
            self._projects_config_path.stat().st_mtime_ns
            if self._projects_config_path and self._projects_config_path.is_file()
            else None
        )
        self.project_registry = project_registry
        self.default_project_id = next(iter(self.project_registry))
        self.project_root = self.project_registry[self.default_project_id]["path"]
        self.extra_allowed_hosts = normalize_allowed_hosts(extra_allowed_hosts)
        self.control_enabled = bool(control_enabled)
        self.staging_media_enabled = bool(staging_media_enabled)
        self.studio_enabled = bool(studio_enabled)
        self.brain_dir = Path(os.path.realpath(str(brain_dir))) if brain_dir is not None else None
        self._studio_lock = threading.Lock()
        self.studio_jobs: dict[str, dict[str, Any]] = {}
        super().__init__(server_address, MissionControlHandler)

    def get_studio_job_snapshot(self, project_id: str) -> dict[str, Any] | None:
        with self._studio_lock:
            job = self.studio_jobs.get(project_id)
            if job is None:
                return None
            copy_job = dict(job)
            copy_job["logTail"] = list(job.get("logTail", []))
            return copy_job

    def try_start_studio_job(self, project_id: str, job_init: dict[str, Any]) -> bool:
        with self._studio_lock:
            cur = self.studio_jobs.get(project_id)
            if cur and cur.get("status") == "running":
                return False
            self.studio_jobs[project_id] = job_init
            return True

    def append_studio_job_log(self, project_id: str, line: str) -> None:
        with self._studio_lock:
            job = self.studio_jobs.get(project_id)
            if job is None:
                return
            logs = list(job.get("logTail", []))
            logs.append(line)
            if len(logs) > STUDIO_JOB_LOG_MAX_LINES:
                logs = logs[-STUDIO_JOB_LOG_MAX_LINES:]
            job["logTail"] = logs

    def finish_studio_job(self, project_id: str, exit_code: int) -> None:
        with self._studio_lock:
            job = self.studio_jobs.get(project_id)
            if job is None:
                return
            job["status"] = "done" if exit_code == 0 else "error"
            job["exitCode"] = int(exit_code)
            job["finishedAt"] = COMMON.utc_now_iso()

    def refresh_projects_if_changed(self) -> dict[str, dict[str, Any]]:
        """Hot-reload `--projects-config` cleanly when its mtime changes."""
        if self._projects_config_path is None:
            return self.project_registry
        with self._registry_lock:
            try:
                cur_mtime = self._projects_config_path.stat().st_mtime_ns
            except OSError:
                return self.project_registry
            if cur_mtime == self._projects_config_mtime_ns:
                return self.project_registry
            try:
                updated = resolve_project_registry(self._cli_projects, str(self._projects_config_path))
                self.project_registry = updated
                self.default_project_id = next(iter(updated))
                self.project_root = updated[self.default_project_id]["path"]
                self._projects_config_mtime_ns = cur_mtime
            except Exception as exc:
                sys.stderr.write(f"[mission-control] projects-config reload warning: {exc}\n")
            return self.project_registry


class MissionControlHandler(BaseHTTPRequestHandler):
    server: MissionControlServer

    STATIC_ROUTES: dict[str, tuple[str, str]] = {
        "/": ("index.html", "text/html; charset=utf-8"),
        "/index.html": ("index.html", "text/html; charset=utf-8"),
        "/app.css": ("app.css", "text/css; charset=utf-8"),
        "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    }

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        msg = COMMON.redact_secrets(format % args)
        sys.stderr.write(f"[mission-control] {msg}\n")

    def _apply_security_headers(self) -> None:
        media_src = "'self'" if self.server.staging_media_enabled else "'none'"
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'self'; script-src 'self'; style-src 'self'; img-src {media_src}; media-src {media_src}; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'none'; require-trusted-types-for 'script'",
        )
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header(
            "Permissions-Policy",
            "camera=(), geolocation=(), microphone=(), focus-without-user-activation=()",
        )
        self.send_header("Vary", "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site")
        self.send_header("Cache-Control", "no-store")

    def _validate_request_origin(
        self,
        is_api: bool,
        is_mutation: bool = False,
        allow_binary_upload: bool = False,
    ) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        port = self.server.server_port
        allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", "127.0.0.1", "localhost"}
        allowed_hosts.update(self.server.extra_allowed_hosts)
        if host not in allowed_hosts:
            self.send_error(HTTPStatus.FORBIDDEN, "Invalid Host header (loopback or allowlisted Tailscale host only).")
            return False

        sec_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        sec_mode = (self.headers.get("Sec-Fetch-Mode") or "").strip().lower()
        sec_dest = (self.headers.get("Sec-Fetch-Dest") or "").strip().lower()

        if is_mutation:
            # Mutations require explicit same-origin Fetch Metadata (if present) and custom action header
            if sec_site and sec_site != "same-origin":
                self.send_error(HTTPStatus.FORBIDDEN, "Cross-site state mutations are prohibited.")
                return False
            if (self.headers.get("X-Mission-Control-Action") or "").strip() != "1":
                self.send_error(HTTPStatus.FORBIDDEN, "Missing X-Mission-Control-Action security header.")
                return False
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if allow_binary_upload:
                if ctype not in STUDIO_ALLOWED_UPLOAD_CONTENT_TYPES and not ctype.startswith("audio/"):
                    self.send_error(
                        HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                        "Content-Type must be application/octet-stream or audio/*.",
                    )
                    return False
                return True
            if ctype != "application/json":
                self.send_error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json.")
                return False
            return True

        if sec_site and sec_site not in ("same-origin", "none"):
            if not is_api and sec_site == "cross-site" and sec_mode == "navigate" and sec_dest == "document":
                return True
            self.send_error(HTTPStatus.FORBIDDEN, "Cross-site requests are prohibited.")
            return False
        return True

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self._apply_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        self._send_bytes(status, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=False).encode("utf-8"))

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        is_api = path.startswith("/api/")
        if not self._validate_request_origin(is_api=is_api, is_mutation=False):
            return

        if path == "/api/snapshot":
            registry = self.server.refresh_projects_if_changed()
            qs = parse_qs(parsed.query)
            requested_id = (qs.get("project") or [self.server.default_project_id])[0]
            if requested_id not in registry:
                self.send_error(HTTPStatus.NOT_FOUND, "Unknown project ID.")
                return
            target_root = registry[requested_id]["path"]
            data = build_snapshot(
                target_root,
                project_registry=registry,
                active_project_id=requested_id,
                control_enabled=self.server.control_enabled,
                staging_media_enabled=self.server.staging_media_enabled,
                studio_enabled=self.server.studio_enabled,
                brain_dir=self.server.brain_dir,
                studio_job=self.server.get_studio_job_snapshot(requested_id) if self.server.studio_enabled else None,
            )
            self._send_json(HTTPStatus.OK, data)
            return

        if path.startswith("/media/"):
            if not self.server.staging_media_enabled:
                self.send_error(HTTPStatus.FORBIDDEN, "Staging media preview is disabled.")
                return
            registry = self.server.refresh_projects_if_changed()
            parts = path[len("/media/") :].split("/", 1)
            if len(parts) != 2 or parts[0] not in registry:
                self.send_error(HTTPStatus.NOT_FOUND, "Media item not found.")
                return
            media_file = resolve_staging_media_path(registry[parts[0]]["path"], parts[1])
            if media_file is None:
                self.send_error(HTTPStatus.NOT_FOUND, "Media file not found or outside staging boundary.")
                return
            self._serve_media_file(media_file)
            return

        if path in self.STATIC_ROUTES:
            fname, ctype = self.STATIC_ROUTES[path]
            fpath = STATIC_DIR / fname
            if not fpath.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "Static asset missing.")
                return
            self._send_bytes(HTTPStatus.OK, ctype, fpath.read_bytes())
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Route not found.")

    def _serve_media_file(self, media_file: Path) -> None:
        """Stream staging MP4/image safely with HTTP Range support for mobile video scrubbing."""
        ctype = STAGING_MEDIA_TYPES.get(media_file.suffix.lower(), "application/octet-stream")
        total = media_file.stat().st_size
        range_header = self.headers.get("Range")
        start = 0
        end = total - 1
        status = HTTPStatus.OK

        if range_header and total > 0:
            m = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
            if not m or (not m.group(1) and not m.group(2)):
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self._apply_security_headers()
                self.send_header("Content-Range", f"bytes */{total}")
                self.end_headers()
                return
            if m.group(1):
                start = int(m.group(1))
                end = int(m.group(2)) if m.group(2) else total - 1
            else:
                suffix_len = int(m.group(2))
                start = max(0, total - suffix_len)
                end = total - 1
            if start >= total or end < start:
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self._apply_security_headers()
                self.send_header("Content-Range", f"bytes */{total}")
                self.end_headers()
                return
            end = min(end, total - 1)
            status = HTTPStatus.PARTIAL_CONTENT

        length = max(0, end - start + 1) if total > 0 else 0
        self.send_response(status)
        self._apply_security_headers()
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        if status == HTTPStatus.PARTIAL_CONTENT:
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
        self.end_headers()
        if self.command == "HEAD" or length == 0:
            return
        with media_file.open("rb") as fh:
            fh.seek(start)
            remaining = length
            while remaining > 0:
                chunk = fh.read(min(MEDIA_STREAM_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)

    def _read_bounded_json_body(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length.")
            return None
        if length < 0 or length > MAX_CONTROL_BODY_BYTES:
            self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Control payload too large.")
            return None
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            self.send_error(HTTPStatus.BAD_REQUEST, "Malformed JSON payload.")
            return None
        if not isinstance(parsed, dict):
            self.send_error(HTTPStatus.BAD_REQUEST, "Payload must be a JSON object.")
            return None
        return parsed

    def _read_bounded_binary_body(self, max_bytes: int) -> bytes | None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length.")
            return None
        if length <= 0:
            self.send_error(HTTPStatus.BAD_REQUEST, "Empty upload payload.")
            return None
        if length > max_bytes:
            self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Upload payload too large.")
            return None
        raw = self.rfile.read(length)
        if not raw:
            self.send_error(HTTPStatus.BAD_REQUEST, "Empty upload payload.")
            return None
        return raw

    def do_POST(self) -> None:
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        studio_routes = (
            "/api/staging/approve",
            "/api/studio/upload-voice",
            "/api/studio/save-hf-token",
            "/api/studio/generate",
        )
        control_routes = ("/api/emergency-stop", "/api/clear-stop")
        if path in studio_routes:
            if not self.server.studio_enabled:
                self._reject_mutation()
                return
        elif path in control_routes:
            if not self.server.control_enabled:
                self._reject_mutation()
                return
        else:
            if not self.server.control_enabled and not self.server.studio_enabled:
                self._reject_mutation()
                return
            self.send_error(HTTPStatus.NOT_FOUND, "Unknown control endpoint.")
            return

        if path == "/api/studio/upload-voice":
            if not self._validate_request_origin(is_api=True, is_mutation=True, allow_binary_upload=True):
                return
            payload_bytes = self._read_bounded_binary_body(MAX_VOICE_UPLOAD_BYTES)
            if payload_bytes is None:
                return
            registry = self.server.refresh_projects_if_changed()
            qs = parse_qs(parsed_url.query)
            target_id = str((qs.get("project") or [self.server.default_project_id])[0])
            if target_id not in registry:
                self.send_error(HTTPStatus.NOT_FOUND, "Unknown projectId.")
                return
            raw_filename = str((qs.get("filename") or ["my_voice.m4a"])[0])
            status_code, resp_payload = save_studio_voice_sample(
                registry[target_id]["path"],
                raw_filename=raw_filename,
                payload=payload_bytes,
            )
            self._send_json(status_code, resp_payload)
            return

        if not self._validate_request_origin(is_api=True, is_mutation=True):
            return

        body = self._read_bounded_json_body()
        if body is None:
            return

        registry = self.server.refresh_projects_if_changed()
        target_id = str(body.get("projectId") or self.server.default_project_id)

        if path == "/api/studio/save-hf-token":
            if target_id not in registry:
                self.send_error(HTTPStatus.NOT_FOUND, "Unknown projectId.")
                return
            status_code, resp_payload = save_studio_hf_token(
                registry[target_id]["path"],
                raw_token=str(body.get("token") or ""),
            )
            self._send_json(status_code, resp_payload)
            return

        if path == "/api/studio/generate":
            if target_id not in registry:
                self.send_error(HTTPStatus.NOT_FOUND, "Unknown projectId.")
                return
            status_code, resp_payload = start_studio_generate_job(
                self.server,
                project_id=target_id,
                project_root=registry[target_id]["path"],
                script_name=str(body.get("script") or "").strip(),
                voice_sample=str(body.get("voiceSample") or "").strip(),
                formats=str(body.get("formats") or "16:9,9:16"),
                use_voice_clone=bool(body.get("useVoiceClone", True)),
                runner_fn=_run_studio_job_thread,
            )
            self._send_json(status_code, resp_payload)
            return

        if path == "/api/staging/approve":
            if not self.server.staging_media_enabled:
                self.send_error(HTTPStatus.FORBIDDEN, "Staging media approval is disabled.")
                return
            if target_id not in registry:
                self.send_error(HTTPStatus.NOT_FOUND, "Unknown projectId.")
                return
            item_id = str(body.get("itemId") or "").strip()
            raw_plats = body.get("platforms")
            platforms = raw_plats if isinstance(raw_plats, list) else list(ALLOWED_PUBLISH_PLATFORMS)
            dry_run = bool(body.get("dryRun", False))
            status_code, payload = write_staging_approval_ticket(
                registry[target_id]["path"],
                item_id=item_id,
                platforms=platforms,
                dry_run=dry_run,
            )
            self._send_json(status_code, payload)
            return

        if target_id == "__all__":
            targets = list(registry.keys())
        elif target_id in registry:
            targets = [target_id]
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Unknown projectId.")
            return

        if path == "/api/emergency-stop":
            reason = str(body.get("reason") or "Stopped by operator via Mission Control.")
            results = {}
            for pid in targets:
                root = registry[pid]["path"]
                results[pid] = COMMON.write_emergency_stop(root, reason=reason)
            self._send_json(HTTPStatus.OK, {"ok": True, "action": "emergency-stop", "results": results})
            return

        cleared = {}
        for pid in targets:
            root = registry[pid]["path"]
            cleared[pid] = COMMON.clear_emergency_stop(root)
        self._send_json(HTTPStatus.OK, {"ok": True, "action": "clear-stop", "cleared": cleared})

    def _reject_mutation(self) -> None:
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self._apply_security_headers()
        self.send_header("Allow", "GET, HEAD")
        self.end_headers()

    do_PUT = _reject_mutation
    do_PATCH = _reject_mutation
    do_DELETE = _reject_mutation


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Zero-Trust local Mission Control v2 dashboard for autonomous-core projects."
    )
    parser.add_argument(
        "--project",
        action="append",
        default=[],
        help="Target project path (or Name=Path). Repeatable for multi-project tabs.",
    )
    parser.add_argument(
        "--projects-config",
        default=None,
        help="Optional JSON file listing projects [{name, path}, ...].",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Local loopback port on 127.0.0.1 (default: 8765)",
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="Optional explicit proxy/Tailscale hostname to allow in Host header (e.g., my-pc.tail1234.ts.net)",
    )
    parser.add_argument(
        "--enable-control",
        action="store_true",
        help="Enable remote Emergency Stop / Resume control endpoints (POST /api/emergency-stop & /api/clear-stop).",
    )
    parser.add_argument(
        "--enable-staging-media",
        action="store_true",
        help="Enable strictly scoped read-only preview streaming for staging/pending_review/ MP4 and preview images.",
    )
    parser.add_argument(
        "--enable-studio",
        action="store_true",
        help="Enable optional ShortForge video studio & staging approval endpoints (studio_addon.py).",
    )
    parser.add_argument(
        "--brain-dir",
        default=None,
        help="Optional Antigravity runtime brain directory (defaults to ~/.gemini/antigravity/brain when present).",
    )
    parser.add_argument(
        "--no-brain-dir",
        action="store_true",
        help="Disable live Antigravity runtime session discovery.",
    )
    args = parser.parse_args(argv)

    brain_dir: Path | None = None
    if not args.no_brain_dir:
        if args.brain_dir:
            candidate = Path(args.brain_dir).expanduser().resolve()
            if candidate.is_dir():
                brain_dir = candidate
        else:
            default_brain = Path.home() / ".gemini" / "antigravity" / "brain"
            if default_brain.is_dir():
                brain_dir = default_brain

    try:
        registry = resolve_project_registry(args.project, args.projects_config)
        httpd = MissionControlServer(
            ("127.0.0.1", args.port),
            extra_allowed_hosts=args.allowed_host,
            project_registry=registry,
            control_enabled=args.enable_control,
            staging_media_enabled=args.enable_staging_media,
            studio_enabled=args.enable_studio,
            cli_projects=args.project,
            projects_config_path=args.projects_config,
            brain_dir=brain_dir,
        )
    except ValueError as exc:
        sys.stderr.write(f"Configuration error: {exc}\n")
        return 2

    url = f"http://127.0.0.1:{httpd.server_port}/"
    mode_label = "Control-Enabled (Kill-Switch ON)" if args.enable_control else "Read-Only"
    sys.stdout.write(f"Autonomous Mission Control v2 ({mode_label}) listening at {url}\n")
    for pid, meta in registry.items():
        sys.stdout.write(f"  - [{pid}] {meta['name']} -> {meta['path']}\n")
    sys.stdout.write("Press Ctrl+C to stop.\n")
    sys.stdout.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        sys.stdout.write("\nShutting down Mission Control.\n")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
