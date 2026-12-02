"""Optional ShortForge video studio & staging/publish queue add-on for Mission Control.

Loaded lazily/explicitly by `tools/mission-control/server.py` and gated behind
`--enable-studio` so core Mission Control remains strictly project-agnostic and
minimal by default. Uses Python 3.11+ standard library only.
"""

from __future__ import annotations

from http import HTTPStatus
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from typing import Any, Callable
from urllib.parse import unquote


MAX_TEXT_READ_BYTES = 128 * 1024
MAX_VOICE_UPLOAD_BYTES = 20 * 1024 * 1024
STUDIO_JOB_LOG_MAX_LINES = 80

STUDIO_VOICE_EXTENSIONS: tuple[str, ...] = (".wav", ".m4a", ".mp3", ".ogg", ".flac", ".mp4", ".webm")
STUDIO_ALLOWED_FORMATS: tuple[str, ...] = ("16:9,9:16", "16:9", "9:16")
SAFE_STUDIO_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
SAFE_HF_TOKEN_RE = re.compile(r"^hf_[A-Za-z0-9_-]{10,256}$")
STUDIO_ALLOWED_UPLOAD_CONTENT_TYPES = frozenset(
    {
        "application/octet-stream",
        "audio/wav",
        "audio/x-wav",
        "audio/wave",
        "audio/mp4",
        "audio/x-m4a",
        "audio/m4a",
        "audio/mpeg",
        "audio/ogg",
        "audio/flac",
        "audio/webm",
        "video/mp4",
        "video/webm",
    }
)

STAGING_MEDIA_TYPES: dict[str, str] = {
    ".mp4": "video/mp4",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}

ALLOWED_PUBLISH_PLATFORMS = ("youtube", "tiktok", "instagram")
SAFE_ITEM_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")

COMMON: Any = None


def bind_common(common_mod: Any) -> None:
    """Bind the shared stdlib common module loaded by server.py."""
    global COMMON
    COMMON = common_mod


def _safe_read_text(path: Path, max_bytes: int = MAX_TEXT_READ_BYTES) -> str | None:
    if not path.is_file() or COMMON.is_reparse_or_symlink_path(path):
        return None
    try:
        raw = path.read_bytes()[:max_bytes]
    except OSError:
        return None
    return COMMON.redact_secrets(raw.decode("utf-8", errors="replace"))


def _is_within_root(root_dir: Path, target_path: Path) -> bool:
    root_norm = os.path.normcase(os.path.realpath(str(root_dir))).replace("\\", "/").casefold().rstrip("/")
    target_norm = os.path.normcase(os.path.realpath(str(target_path))).replace("\\", "/").casefold().rstrip("/")
    return target_norm == root_norm or target_norm.startswith(root_norm + "/")


def resolve_staging_media_path(project_root: Path, raw_rel: str) -> Path | None:
    """Resolve a media path strictly inside `<project_root>/staging/pending_review` (fail-closed)."""
    if not raw_rel or "\x00" in raw_rel:
        return None
    norm = unquote(raw_rel).replace("\\", "/").lstrip("/")
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return None
    for seg in parts:
        if seg in (".", "..") or seg.startswith(".") or ":" in seg:
            return None

    staging_root = Path(os.path.realpath(str(project_root / "staging" / "pending_review")))
    if not staging_root.is_dir() or COMMON.is_reparse_or_symlink_path(staging_root):
        return None

    cur = staging_root
    for seg in parts:
        cur = cur / seg
        if not cur.exists() or COMMON.is_reparse_or_symlink_path(cur):
            return None

    if not cur.is_file() or cur.suffix.lower() not in STAGING_MEDIA_TYPES:
        return None

    canonical = Path(os.path.realpath(str(cur)))
    return canonical if _is_within_root(staging_root, canonical) else None


def collect_staging_items(project_root: Path, project_id: str) -> list[dict[str, Any]]:
    """List review-ready deliverables under `staging/pending_review/`."""
    staging_root = project_root / "staging" / "pending_review"
    if not staging_root.is_dir() or COMMON.is_reparse_or_symlink_path(staging_root):
        return []
    queue_root = project_root / "staging" / "approved_queue"
    ledger_episodes: dict[str, Any] = {}
    ledger_raw = _safe_read_text(project_root / "staging" / "published_ledger.json")
    if ledger_raw:
        try:
            parsed_ledger = json.loads(ledger_raw)
            if isinstance(parsed_ledger, dict) and isinstance(parsed_ledger.get("episodes"), dict):
                ledger_episodes = parsed_ledger["episodes"]
        except json.JSONDecodeError:
            pass

    items: list[dict[str, Any]] = []
    try:
        children = sorted(staging_root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return []

    for sub in children[:20]:
        if not sub.is_dir() or sub.name.startswith(".") or COMMON.is_reparse_or_symlink_path(sub):
            continue
        summary_data: dict[str, Any] = {}
        summary_raw = _safe_read_text(sub / "staging_summary.json")
        if summary_raw:
            try:
                parsed = json.loads(summary_raw)
                if isinstance(parsed, dict):
                    summary_data = parsed
            except json.JSONDecodeError:
                pass

        prov_data: dict[str, Any] = {}
        prov_raw = _safe_read_text(sub / "provenance.json")
        if prov_raw:
            try:
                parsed = json.loads(prov_raw)
                if isinstance(parsed, dict):
                    prov_data = parsed
            except json.JSONDecodeError:
                pass

        mp4s = sorted(
            p for p in sub.iterdir() if p.is_file() and p.suffix.lower() == ".mp4" and not COMMON.is_reparse_or_symlink_path(p)
        )
        imgs = sorted(
            p
            for p in sub.iterdir()
            if p.is_file()
            and p.suffix.lower() in (".jpg", ".jpeg", ".png", ".webp")
            and not COMMON.is_reparse_or_symlink_path(p)
        )
        if not mp4s and not imgs:
            continue

        video_url = f"/media/{project_id}/{sub.name}/{mp4s[0].name}" if mp4s else ""
        preview_urls = [f"/media/{project_id}/{sub.name}/{img.name}" for img in imgs[:4]]
        size_bytes = int(summary_data.get("size_bytes") or (mp4s[0].stat().st_size if mp4s else 0))

        queued = False
        queued_platforms: list[str] = []
        queued_dry_run = False
        ticket_raw = _safe_read_text(queue_root / f"{sub.name}.json")
        if ticket_raw:
            try:
                ticket_obj = json.loads(ticket_raw)
                if isinstance(ticket_obj, dict):
                    queued = True
                    queued_platforms = [str(p) for p in ticket_obj.get("platforms", [])]
                    queued_dry_run = bool(ticket_obj.get("dryRun", False))
            except json.JSONDecodeError:
                pass

        ep_ledger = ledger_episodes.get(sub.name) if isinstance(ledger_episodes.get(sub.name), dict) else {}
        raw_plats = ep_ledger.get("platforms") if isinstance(ep_ledger.get("platforms"), dict) else {}
        publish_status: dict[str, dict[str, Any]] = {}
        for plat_key, plat_val in raw_plats.items():
            if isinstance(plat_val, dict):
                publish_status[str(plat_key)] = {
                    "status": str(plat_val.get("status") or "unknown"),
                    "url": str(plat_val.get("url") or ""),
                    "message": COMMON.redact_secrets(str(plat_val.get("message") or "")),
                    "timestamp": str(plat_val.get("timestamp") or ""),
                }

        items.append(
            {
                "id": sub.name,
                "title": COMMON.redact_secrets(str(summary_data.get("title") or sub.name)),
                "durationSec": round(float(summary_data.get("duration_sec") or 0.0), 2),
                "sizeMb": round(size_bytes / (1024 * 1024), 2) if size_bytes else 0.0,
                "costUsd": float(summary_data.get("total_cost_usd", prov_data.get("total_cost_usd", 0.0)) or 0.0),
                "requiresAiDisclosure": bool(prov_data.get("requires_ai_disclosure", False)),
                "videoUrl": video_url,
                "posterUrl": preview_urls[0] if preview_urls else "",
                "previewUrls": preview_urls,
                "queued": queued,
                "queuedPlatforms": queued_platforms,
                "queuedDryRun": queued_dry_run,
                "publishStatus": publish_status,
            }
        )
    return items


def write_staging_approval_ticket(
    project_root: Path,
    item_id: str,
    platforms: list[str],
    dry_run: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Atomically write an operator-approved publish ticket into `staging/approved_queue/` under lock."""
    stop_info = COMMON.read_emergency_stop(project_root)
    if stop_info:
        return HTTPStatus.CONFLICT, {"error": "Emergency stop is active; clear stop before approving publish."}

    if not SAFE_ITEM_ID_RE.fullmatch(item_id) or ".." in item_id:
        return HTTPStatus.BAD_REQUEST, {"error": "Invalid staging itemId."}

    staging_root = project_root / "staging" / "pending_review"
    if not staging_root.is_dir() or COMMON.is_reparse_or_symlink_path(staging_root):
        return HTTPStatus.NOT_FOUND, {"error": "Staging directory not found."}
    item_dir = staging_root / item_id
    if not item_dir.is_dir() or COMMON.is_reparse_or_symlink_path(item_dir):
        return HTTPStatus.NOT_FOUND, {"error": "Staging item not found."}

    clean_platforms = [p for p in dict.fromkeys(str(x).strip().lower() for x in platforms) if p in ALLOWED_PUBLISH_PLATFORMS]
    if not clean_platforms:
        return HTTPStatus.BAD_REQUEST, {"error": "At least one valid platform (youtube, tiktok, instagram) is required."}

    queue_dir = project_root / "staging" / "approved_queue"
    queue_dir.mkdir(parents=True, exist_ok=True)
    ticket = {
        "schemaVersion": "1.0",
        "itemId": item_id,
        "platforms": clean_platforms,
        "dryRun": bool(dry_run),
        "approvedAt": COMMON.utc_now_iso(),
        "approvedVia": "mission-control",
    }
    ticket_path = queue_dir / f"{item_id}.json"
    lock_path = queue_dir / ".queue.lock"
    with COMMON.file_lock(lock_path):
        COMMON.atomic_write_json(ticket_path, ticket)
    return HTTPStatus.OK, {"ok": True, "action": "staging-approve", "ticket": ticket}


def is_studio_project(project_root: Path) -> bool:
    builder = project_root / "pipeline" / "build_progression_episode.py"
    return builder.is_file() and not COMMON.is_reparse_or_symlink_path(builder)


def _check_hf_token_ready(project_root: Path) -> bool:
    if os.environ.get("HF_TOKEN", "").strip():
        return True
    env_file = project_root / ".env"
    if env_file.is_file() and not COMMON.is_reparse_or_symlink_path(env_file):
        raw = _safe_read_text(env_file)
        if raw:
            for line in raw.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                key, val = stripped.split("=", 1)
                if key.strip() == "HF_TOKEN" and val.strip().strip('"').strip("'"):
                    return True
    hf_cache = Path.home() / ".cache" / "huggingface" / "hub" / "models--kyutai--pocket-tts"
    return hf_cache.is_dir()


def _studio_idle_job() -> dict[str, Any]:
    return {
        "status": "idle",
        "script": "",
        "voiceSample": "",
        "formats": "16:9,9:16",
        "startedAt": "",
        "finishedAt": "",
        "exitCode": None,
        "logTail": [],
    }


def collect_studio_status(project_root: Path, active_job: dict[str, Any] | None = None) -> dict[str, Any]:
    if not is_studio_project(project_root):
        return {"available": False}

    scripts_list: list[dict[str, Any]] = []
    scripts_dir = project_root / "scripts"
    if scripts_dir.is_dir() and not COMMON.is_reparse_or_symlink_path(scripts_dir):
        candidates: list[Path] = []
        try:
            for p in scripts_dir.iterdir():
                if (
                    p.is_file()
                    and p.suffix.lower() == ".json"
                    and SAFE_STUDIO_FILENAME_RE.fullmatch(p.name)
                    and (p.name.startswith("vp") or p.name.startswith("sim"))
                    and not COMMON.is_reparse_or_symlink_path(p)
                ):
                    candidates.append(p)
        except OSError:
            candidates = []
        candidates.sort(key=lambda p: (0 if p.name.startswith("vp") else 1, len(p.name), p.name))
        for sp in candidates[:30]:
            title = sp.stem
            scene_count = 0
            raw = _safe_read_text(sp)
            if raw:
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        title = COMMON.redact_secrets(str(parsed.get("title") or sp.stem))
                        scenes = parsed.get("scenes")
                        if isinstance(scenes, list):
                            scene_count = len(scenes)
                except json.JSONDecodeError:
                    pass
            scripts_list.append(
                {
                    "id": sp.name,
                    "title": title,
                    "sceneCount": scene_count,
                    "engine": "progression" if sp.name.startswith("vp") else "simulation",
                }
            )

    samples_list: list[dict[str, Any]] = []
    samples_dir = project_root / "assets" / "voice_samples"
    if samples_dir.is_dir() and not COMMON.is_reparse_or_symlink_path(samples_dir):
        try:
            sample_paths = sorted(
                (
                    p
                    for p in samples_dir.iterdir()
                    if p.is_file()
                    and p.suffix.lower() in STUDIO_VOICE_EXTENSIONS
                    and SAFE_STUDIO_FILENAME_RE.fullmatch(p.name)
                    and not COMMON.is_reparse_or_symlink_path(p)
                ),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        except OSError:
            sample_paths = []
        for vf in sample_paths[:20]:
            try:
                st = vf.stat()
            except OSError:
                continue
            samples_list.append(
                {
                    "name": vf.name,
                    "sizeBytes": int(st.st_size),
                    "updatedAt": int(st.st_mtime),
                }
            )

    venv_ready = (
        (project_root / ".venv-clone" / "Scripts" / "python.exe").is_file()
        or (project_root / ".venv-clone" / "bin" / "python").is_file()
    )
    hf_ready = _check_hf_token_ready(project_root)

    return {
        "available": True,
        "scripts": scripts_list,
        "voiceSamples": samples_list,
        "voiceClone": {
            "venvReady": venv_ready,
            "hfTokenSet": hf_ready,
            "ready": venv_ready and hf_ready,
        },
        "job": active_job if active_job is not None else _studio_idle_job(),
    }


def _sanitize_voice_filename(raw_name: str) -> str | None:
    name = (raw_name or "").strip()
    if not name or "\x00" in name or ".." in name or "/" in name or "\\" in name:
        return None
    ext = Path(name).suffix.lower()
    if ext not in STUDIO_VOICE_EXTENSIONS:
        return None
    stem = Path(name).stem
    clean_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-")
    if not clean_stem:
        clean_stem = "my_voice"
    candidate = f"{clean_stem[:68]}{ext}"
    if not SAFE_STUDIO_FILENAME_RE.fullmatch(candidate):
        return None
    return candidate


def save_studio_voice_sample(project_root: Path, raw_filename: str, payload: bytes) -> tuple[int, dict[str, Any]]:
    """Safely validate and save an uploaded user voice sample inside `assets/voice_samples/`."""
    if not is_studio_project(project_root):
        return HTTPStatus.NOT_FOUND, {"error": "Video studio is not available for this project."}
    if not payload:
        return HTTPStatus.BAD_REQUEST, {"error": "Uploaded audio file is empty."}
    if len(payload) > MAX_VOICE_UPLOAD_BYTES:
        return HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Audio file exceeds 20 MB limit."}

    safe_name = _sanitize_voice_filename(raw_filename)
    if safe_name is None:
        return HTTPStatus.BAD_REQUEST, {
            "error": "Invalid audio filename or unsupported extension (.wav, .m4a, .mp3, .ogg, .flac, .mp4, .webm)."
        }

    assets_dir = project_root / "assets"
    if assets_dir.exists() and COMMON.is_reparse_or_symlink_path(assets_dir):
        return HTTPStatus.FORBIDDEN, {"error": "Refusing symlinked assets directory."}
    samples_dir = assets_dir / "voice_samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    if COMMON.is_reparse_or_symlink_path(samples_dir):
        return HTTPStatus.FORBIDDEN, {"error": "Refusing symlinked voice_samples directory."}

    dest = samples_dir / safe_name
    if dest.exists() and COMMON.is_reparse_or_symlink_path(dest):
        return HTTPStatus.FORBIDDEN, {"error": "Refusing symlinked voice sample file."}
    if not _is_within_root(samples_dir, dest):
        return HTTPStatus.BAD_REQUEST, {"error": "Target path escapes voice_samples boundary."}

    tmp_path = samples_dir / f".upload_{os.getpid()}_{threading.get_ident()}.tmp"
    try:
        tmp_path.write_bytes(payload)
        os.replace(tmp_path, dest)
    except OSError as exc:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Failed to save voice sample: {exc}"}

    return HTTPStatus.OK, {
        "ok": True,
        "action": "studio-upload-voice",
        "filename": safe_name,
        "sizeBytes": len(payload),
    }


def save_studio_hf_token(project_root: Path, raw_token: str) -> tuple[int, dict[str, Any]]:
    """Persist `HF_TOKEN` into `<project_root>/.env` under lock without echoing the secret."""
    if not is_studio_project(project_root):
        return HTTPStatus.NOT_FOUND, {"error": "Video studio is not available for this project."}
    token = (raw_token or "").strip()
    if not SAFE_HF_TOKEN_RE.fullmatch(token):
        return HTTPStatus.BAD_REQUEST, {"error": "Invalid Hugging Face token format (expected hf_...)."}

    env_path = project_root / ".env"
    if env_path.exists() and COMMON.is_reparse_or_symlink_path(env_path):
        return HTTPStatus.FORBIDDEN, {"error": "Refusing symlinked .env file."}

    lock_path = project_root / COMMON.STATE_DIR_NAME / COMMON.STATE_LOCK_NAME
    with COMMON.file_lock(lock_path):
        existing_lines: list[str] = []
        if env_path.is_file():
            existing_lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()

        new_lines: list[str] = []
        replaced = False
        for line in existing_lines:
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped and stripped.split("=", 1)[0].strip() == "HF_TOKEN":
                if not replaced:
                    new_lines.append(f"HF_TOKEN={token}")
                    replaced = True
            else:
                new_lines.append(line)
        if not replaced:
            new_lines.append(f"HF_TOKEN={token}")

        tmp_path = project_root / f".env.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            tmp_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            os.replace(tmp_path, env_path)
        except OSError as exc:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Failed to write .env: {exc}"}

    return HTTPStatus.OK, {"ok": True, "action": "studio-save-hf-token", "hfTokenSet": True}


def _resolve_studio_python(project_root: Path) -> str:
    for candidate in (
        project_root / ".venv" / "Scripts" / "python.exe",
        project_root / ".venv" / "bin" / "python",
    ):
        if candidate.is_file() and not COMMON.is_reparse_or_symlink_path(candidate):
            return str(candidate)
    return sys.executable


def _build_studio_command(
    project_root: Path,
    script_name: str,
    voice_sample: str,
    formats: str,
    use_voice_clone: bool,
) -> tuple[int, list[str] | dict[str, Any]]:
    if not SAFE_STUDIO_FILENAME_RE.fullmatch(script_name) or not script_name.endswith(".json"):
        return HTTPStatus.BAD_REQUEST, {"error": "Invalid script filename."}
    if not (script_name.startswith("vp") or script_name.startswith("sim")):
        return HTTPStatus.BAD_REQUEST, {"error": "Script must start with vp or sim."}

    scripts_dir = project_root / "scripts"
    script_path = scripts_dir / script_name
    if not script_path.is_file() or COMMON.is_reparse_or_symlink_path(script_path) or not _is_within_root(scripts_dir, script_path):
        return HTTPStatus.NOT_FOUND, {"error": "Selected script not found."}

    clean_formats = ",".join(part.strip() for part in str(formats or "16:9,9:16").split(",") if part.strip())
    if clean_formats not in STUDIO_ALLOWED_FORMATS:
        return HTTPStatus.BAD_REQUEST, {"error": "Unsupported formats selection."}

    builder_name = "build_progression_episode.py" if script_name.startswith("vp") else "build_sim_episode.py"
    builder_path = project_root / "pipeline" / builder_name
    if not builder_path.is_file() or COMMON.is_reparse_or_symlink_path(builder_path):
        return HTTPStatus.NOT_FOUND, {"error": f"Builder script missing: {builder_name}"}

    cmd = [
        _resolve_studio_python(project_root),
        "-u",
        str(builder_path),
        str(script_path),
        "--formats",
        clean_formats,
        "--ypp-mode",
        "strict",
    ]

    clean_sample = str(voice_sample or "").strip()
    if use_voice_clone and clean_sample:
        if not SAFE_STUDIO_FILENAME_RE.fullmatch(clean_sample) or Path(clean_sample).suffix.lower() not in STUDIO_VOICE_EXTENSIONS:
            return HTTPStatus.BAD_REQUEST, {"error": "Invalid voiceSample filename."}
        samples_dir = project_root / "assets" / "voice_samples"
        sample_path = samples_dir / clean_sample
        if not sample_path.is_file() or COMMON.is_reparse_or_symlink_path(sample_path) or not _is_within_root(samples_dir, sample_path):
            return HTTPStatus.NOT_FOUND, {"error": "Selected voice sample file not found."}
        cmd.extend(["--voice-clone-provider", "local", "--voice-sample-wav", str(sample_path)])

    return HTTPStatus.OK, cmd


def run_studio_job_thread(
    server: Any,
    project_id: str,
    project_root: Path,
    cmd: list[str],
) -> None:
    rc = -1
    proc: subprocess.Popen[str] | None = None
    try:
        child_env = os.environ.copy()
        child_env.setdefault("PYTHONUNBUFFERED", "1")
        child_env.setdefault("PYTHONIOENCODING", "utf-8")
        proc = subprocess.Popen(
            cmd,
            cwd=str(project_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=child_env,
        )
        if proc.stdout is not None:
            for raw_line in proc.stdout:
                cleaned = COMMON.redact_secrets(raw_line.rstrip("\r\n"))
                if not cleaned:
                    continue
                server.append_studio_job_log(project_id, cleaned)
        rc = proc.wait()
    except Exception as exc:
        server.append_studio_job_log(project_id, COMMON.redact_secrets(f"Studio runner error: {exc}"))
        rc = -1
    finally:
        if proc is not None and proc.stdout is not None:
            try:
                proc.stdout.close()
            except Exception:
                pass
        server.finish_studio_job(project_id, rc)


def start_studio_generate_job(
    server: Any,
    project_id: str,
    project_root: Path,
    script_name: str,
    voice_sample: str,
    formats: str,
    use_voice_clone: bool,
    runner_fn: Callable[[Any, str, Path, list[str]], None] = run_studio_job_thread,
) -> tuple[int, dict[str, Any]]:
    """Validate inputs and spawn a background local video generation job."""
    if not is_studio_project(project_root):
        return HTTPStatus.NOT_FOUND, {"error": "Video studio is not available for this project."}
    stop_info = COMMON.read_emergency_stop(project_root)
    if stop_info:
        return HTTPStatus.CONFLICT, {"error": "Emergency stop is active; clear stop before generating video."}

    status_code, cmd_or_err = _build_studio_command(
        project_root,
        script_name=script_name,
        voice_sample=voice_sample,
        formats=formats,
        use_voice_clone=use_voice_clone,
    )
    if status_code != HTTPStatus.OK or not isinstance(cmd_or_err, list):
        return status_code, cmd_or_err if isinstance(cmd_or_err, dict) else {"error": "Invalid studio request."}

    job_init = {
        "status": "running",
        "script": script_name,
        "voiceSample": voice_sample if use_voice_clone else "",
        "formats": ",".join(part.strip() for part in str(formats or "16:9,9:16").split(",") if part.strip()),
        "startedAt": COMMON.utc_now_iso(),
        "finishedAt": "",
        "exitCode": None,
        "logTail": [f"Başlatıldı: {script_name} ({voice_sample or 'default-tts'})"],
    }
    if not server.try_start_studio_job(project_id, job_init):
        return HTTPStatus.CONFLICT, {"error": "A video generation job is already running for this project."}

    worker = threading.Thread(
        target=runner_fn,
        args=(server, project_id, project_root, cmd_or_err),
        daemon=True,
    )
    worker.start()
    return HTTPStatus.ACCEPTED, {"ok": True, "action": "studio-generate", "job": server.get_studio_job_snapshot(project_id)}
