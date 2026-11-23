"""Zero-dependency, loopback-only, read-only Agent Mission Control server.

Serves a live local web UI (`127.0.0.1`) that monitors any project's:
- `.agent-state/task_state.json` (active goal, constraints, tasks)
- `.agent-state/DECISIONS.md` (architectural & security decisions)
- `.agent-state/HANDOFF.md` (latest handoff envelope)
- `.agent-state/PROGRESS.md` (append-only session notes)
- `.autonomous-state/loop_state.json` (6-dimensional circuit breaker telemetry)
- `.autonomous-state/audit.jsonl` (recent secret-redacted tool calls)

Security posture:
- Python 3.11+ stdlib only (zero external packages), safe under `python -I -B -X utf8`
- Strictly binds to `127.0.0.1` only (refuses non-loopback hosts)
- Strictly read-only (`GET` / `HEAD` only; rejects mutations with HTTP 405)
- Strict `Host` header + `Sec-Fetch-Site` Fetch Metadata validation (blocks DNS rebinding & cross-site reads)
- Enforced CSP (`require-trusted-types-for 'script'`, `img-src 'none'`, `frame-ancestors 'none'`),
  COOP, CORP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Permissions-Policy`
- Defense-in-depth secret redaction applied before serving any file snippet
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
from urllib.parse import urlparse


SCRIPT_DIR = Path(__file__).resolve().parent
STATIC_DIR = SCRIPT_DIR / "static"
REPO_ROOT = SCRIPT_DIR.parent.parent
COMMON_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "common.py"
POLICY_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "policy.json"

MAX_TEXT_READ_BYTES = 128 * 1024  # 128 KiB per markdown/json artifact
MAX_AUDIT_TAIL_LINES = 80


def _load_common() -> Any:
    spec = importlib.util.spec_from_file_location("_autonomous_core_common_mc", str(COMMON_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load shared security helpers: {COMMON_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


COMMON = _load_common()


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
    """Extract markdown decision rows cleanly from `.agent-state/DECISIONS.md`."""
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
        # Skip header and separator rows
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
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    entries.reverse()  # Newest first
    return entries


def build_snapshot(project_root: Path, policy_path: Path = POLICY_PATH) -> dict[str, Any]:
    """Assemble a read-only, secret-redacted telemetry snapshot for the target project."""
    resolved_root = Path(os.path.realpath(str(project_root)))
    policy: dict[str, Any] = {}
    try:
        policy = COMMON.load_policy(policy_path)
    except Exception:
        policy = {}

    cb_limits = policy.get("circuitBreaker", {})
    agent_state_dir = resolved_root / ".agent-state"
    runtime_state_dir = resolved_root / COMMON.STATE_DIR_NAME

    # 1. Task state JSON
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

    # 2. Markdown artifacts
    decisions_md = _safe_read_text(agent_state_dir / "DECISIONS.md")
    progress_md = _safe_read_text(agent_state_dir / "PROGRESS.md")
    handoff_md = _safe_read_text(agent_state_dir / "HANDOFF.md")

    # 3. Runtime loop state (circuit breaker)
    loop_state: dict[str, Any] = {}
    loop_raw = _safe_read_text(runtime_state_dir / COMMON.LOOP_STATE_NAME)
    if loop_raw:
        try:
            parsed_loop = json.loads(loop_raw)
            if isinstance(parsed_loop, dict):
                loop_state = parsed_loop
        except json.JSONDecodeError:
            loop_state = {"tripped": True, "tripReason": "Corrupt loop_state.json"}

    now_ts = time.time()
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
        isinstance(p, dict) and p.get("gitHeadSha") == git_head for p in (verified_passes if isinstance(verified_passes, list) else [])
    )

    audit_entries = _read_audit_tail(resolved_root)

    return {
        "generatedAt": COMMON.utc_now_iso(),
        "projectName": resolved_root.name,
        "projectPath": str(resolved_root),
        "gitHeadSha": git_head,
        "hasAgentStateDir": agent_state_dir.is_dir(),
        "hasRuntimeStateDir": runtime_state_dir.is_dir(),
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


ALLOWED_HOST_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::\d{1,5})?$")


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


class MissionControlServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        project_root: Path,
        extra_allowed_hosts: list[str] | None = None,
    ) -> None:
        self.project_root = Path(os.path.realpath(str(project_root)))
        self.extra_allowed_hosts = normalize_allowed_hosts(extra_allowed_hosts)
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
        # Quiet, redacted loopback logs to stderr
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
        self.send_header("Permissions-Policy", "camera=(), geolocation=(), microphone=(), focus-without-user-activation=()")
        self.send_header("Vary", "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site")
        self.send_header("Cache-Control", "no-store")

    def _validate_request_origin(self, is_api: bool) -> bool:
        """Block DNS rebinding (Host check) & cross-site API reads (Fetch Metadata)."""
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

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        is_api = path.startswith("/api/")
        if not self._validate_request_origin(is_api=is_api):
            return

        if path == "/api/snapshot":
            data = build_snapshot(self.server.project_root)
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", body)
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

    def _reject_mutation(self) -> None:
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self._apply_security_headers()
        self.send_header("Allow", "GET, HEAD")
        self.end_headers()

    do_POST = _reject_mutation
    do_PUT = _reject_mutation
    do_PATCH = _reject_mutation
    do_DELETE = _reject_mutation


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Zero-Trust read-only local Mission Control dashboard for autonomous-core projects."
    )
    parser.add_argument(
        "--project",
        default=".",
        help="Target project directory containing .agent-state/ and .autonomous-state/",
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
    args = parser.parse_args(argv)

    project_root = Path(args.project).resolve()
    if not project_root.is_dir():
        sys.stderr.write(f"Project directory does not exist: {project_root}\n")
        return 2

    try:
        httpd = MissionControlServer(("127.0.0.1", args.port), project_root, extra_allowed_hosts=args.allowed_host)
    except ValueError as exc:
        sys.stderr.write(f"Configuration error: {exc}\n")
        return 2
    url = f"http://127.0.0.1:{httpd.server_port}/"
    sys.stdout.write(f"Autonomous Mission Control (Read-Only) listening at {url}\n")
    sys.stdout.write(f"Monitoring project: {project_root}\n")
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
