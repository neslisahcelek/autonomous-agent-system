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
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any
from urllib.parse import parse_qs, urlparse


SCRIPT_DIR = Path(__file__).resolve().parent
STATIC_DIR = SCRIPT_DIR / "static"
REPO_ROOT = SCRIPT_DIR.parent.parent
COMMON_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "common.py"
POLICY_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "policy.json"

MAX_TEXT_READ_BYTES = 128 * 1024
MAX_AUDIT_TAIL_LINES = 120
MAX_CONTROL_BODY_BYTES = 4096
ACTIVE_AGENT_WINDOW_SEC = 90.0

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


COMMON = _load_common()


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
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    entries.reverse()
    return entries


def _load_loop_state_raw(project_root: Path) -> dict[str, Any]:
    loop_raw = _safe_read_text(project_root / COMMON.STATE_DIR_NAME / COMMON.LOOP_STATE_NAME)
    if not loop_raw:
        return {}
    try:
        parsed = json.loads(loop_raw)
        return parsed if isinstance(parsed, dict) else {"tripped": True, "tripReason": "Invalid loop_state.json"}
    except json.JSONDecodeError:
        return {"tripped": True, "tripReason": "Corrupt loop_state.json"}


def _extract_agents_list(
    loop_state: dict[str, Any],
    emergency_stop: dict[str, Any] | None,
    now_ts: float,
) -> list[dict[str, Any]]:
    raw_agents = loop_state.get("agents")
    buckets: list[dict[str, Any]] = []
    if isinstance(raw_agents, dict) and raw_agents:
        for item in raw_agents.values():
            if isinstance(item, dict):
                buckets.append(item)
    elif loop_state.get("conversationId") or loop_state.get("totalCalls") or loop_state.get("recentCallTimestamps"):
        buckets.append(loop_state)

    out: list[dict[str, Any]] = []
    for b in buckets:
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

        out.append(
            {
                "conversationId": str(b.get("conversationId") or "default"),
                "role": str(b.get("role") or "primary"),
                "lastUserInput": COMMON.redact_secrets(str(b.get("lastUserInput") or ""))[:140],
                "status": status,
                "lastTool": str(b.get("lastTool") or "—"),
                "lastSummary": COMMON.redact_secrets(str(b.get("lastSummary") or ""))[:160],
                "lastStatus": str(b.get("lastStatus") or "ok"),
                "totalCalls": int(b.get("totalCalls", 0) or 0),
                "callsLastMinute": len(recent_calls),
                "consecutiveErrors": int(b.get("consecutiveErrors", 0) or 0),
                "tripped": is_tripped,
                "tripReason": str(b.get("tripReason") or ""),
                "updatedAt": updated_at if isinstance(updated_at, (int, float)) else 0,
            }
        )

    out.sort(key=lambda a: (a["status"] != "active", -float(a["updatedAt"] or 0)))
    return out


def _summarize_project_tab(
    pid: str,
    meta: dict[str, Any],
    now_ts: float,
) -> dict[str, Any]:
    root: Path = meta["path"]
    stop_info = COMMON.read_emergency_stop(root)
    loop_state = _load_loop_state_raw(root)
    agents = _extract_agents_list(loop_state, stop_info, now_ts)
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


def build_snapshot(
    project_root: Path,
    policy_path: Path = POLICY_PATH,
    project_registry: dict[str, dict[str, Any]] | None = None,
    active_project_id: str | None = None,
    control_enabled: bool = False,
) -> dict[str, Any]:
    """Assemble a secret-redacted telemetry snapshot for the selected project and tabs."""
    resolved_root = Path(os.path.realpath(str(project_root)))
    try:
        policy = COMMON.load_policy(policy_path)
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

    projects_summary = [_summarize_project_tab(pid, meta, now_ts) for pid, meta in project_registry.items()]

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
    agents = _extract_agents_list(loop_state, emergency_stop, now_ts)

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

    return {
        "generatedAt": COMMON.utc_now_iso(),
        "controlEnabled": control_enabled,
        "activeProjectId": active_project_id,
        "projects": projects_summary,
        "projectName": project_registry[active_project_id]["name"],
        "projectPath": str(resolved_root),
        "gitHeadSha": git_head,
        "hasAgentStateDir": agent_state_dir.is_dir(),
        "hasRuntimeStateDir": runtime_state_dir.is_dir(),
        "emergencyStop": emergency_stop or {"active": False, "reason": "", "stoppedAt": ""},
        "agents": agents,
        "taskState": task_state,
        "taskStateError": task_state_error,
        "decisions": _parse_decisions_table(decisions_md),
        "decisionsRaw": decisions_md,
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
    ) -> None:
        if project_registry is None:
            resolved = Path(os.path.realpath(str(project_root or ".")))
            project_registry = {
                _slugify(resolved.name, set()): {"id": _slugify(resolved.name, set()), "name": resolved.name, "path": resolved}
            }
        self.project_registry = project_registry
        self.default_project_id = next(iter(self.project_registry))
        self.project_root = self.project_registry[self.default_project_id]["path"]
        self.extra_allowed_hosts = normalize_allowed_hosts(extra_allowed_hosts)
        self.control_enabled = bool(control_enabled)
        super().__init__(server_address, MissionControlHandler)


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
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'none'; "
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

    def _validate_request_origin(self, is_api: bool, is_mutation: bool = False) -> bool:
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
            qs = parse_qs(parsed.query)
            requested_id = (qs.get("project") or [self.server.default_project_id])[0]
            if requested_id not in self.server.project_registry:
                self.send_error(HTTPStatus.NOT_FOUND, "Unknown project ID.")
                return
            target_root = self.server.project_registry[requested_id]["path"]
            data = build_snapshot(
                target_root,
                project_registry=self.server.project_registry,
                active_project_id=requested_id,
                control_enabled=self.server.control_enabled,
            )
            self._send_json(HTTPStatus.OK, data)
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

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if not self.server.control_enabled:
            self._reject_mutation()
            return
        if path not in ("/api/emergency-stop", "/api/clear-stop"):
            self.send_error(HTTPStatus.NOT_FOUND, "Unknown control endpoint.")
            return
        if not self._validate_request_origin(is_api=True, is_mutation=True):
            return

        body = self._read_bounded_json_body()
        if body is None:
            return

        target_id = str(body.get("projectId") or self.server.default_project_id)
        if target_id == "__all__":
            targets = list(self.server.project_registry.keys())
        elif target_id in self.server.project_registry:
            targets = [target_id]
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Unknown projectId.")
            return

        if path == "/api/emergency-stop":
            reason = str(body.get("reason") or "Stopped by operator via Mission Control.")
            results = {}
            for pid in targets:
                root = self.server.project_registry[pid]["path"]
                results[pid] = COMMON.write_emergency_stop(root, reason=reason)
            self._send_json(HTTPStatus.OK, {"ok": True, "action": "emergency-stop", "results": results})
            return

        cleared = {}
        for pid in targets:
            root = self.server.project_registry[pid]["path"]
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
    args = parser.parse_args(argv)

    try:
        registry = resolve_project_registry(args.project, args.projects_config)
        httpd = MissionControlServer(
            ("127.0.0.1", args.port),
            extra_allowed_hosts=args.allowed_host,
            project_registry=registry,
            control_enabled=args.enable_control,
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
