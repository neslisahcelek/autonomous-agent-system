"""Shared zero-dependency utilities for autonomous-core security hooks.

Strictly Python 3.11+ standard library only (zero external supply-chain surface).
Designed to work safely under isolated mode (`python -I -B -X utf8`) on Windows,
Linux, and macOS.
"""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any, Callable, Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl


DEFAULT_MAX_STDIN_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap
STATE_DIR_NAME = ".autonomous-state"
AUDIT_LOG_NAME = "audit.jsonl"
PAPERCUTS_LOG_NAME = "papercuts.jsonl"
LOOP_STATE_NAME = "loop_state.json"
LOOP_CONTROL_NAME = "loop_control.json"
EMERGENCY_STOP_NAME = "emergency_stop.flag"
STATE_LOCK_NAME = ".state.lock"
PROJECT_POLICY_OVERRIDE_REL = Path(".agents") / "policy.override.json"

ALLOWED_OVERRIDE_KEYS = frozenset(
    {
        "schemaVersion",
        "extraAllowedCommandPrefixes",
        "extraVerificationCommandPrefixes",
        "extraAskCommandPrefixes",
        "extraDeniedCommandPrefixes",
        "extraSensitiveFilePatterns",
        "extraSensitiveDirSegments",
        "circuitBreaker",
    }
)
UNSAFE_PREFIX_CHARS_RE = re.compile(r"[;&|`$><\r\n]|\.\.|\\\\|//")

# Untrusted repositories must never allowlist generic shells, file readers, archivers,
# or bare interpreters via `.agents/policy.override.json`.
BLOCKED_OVERRIDE_BARE_EXECUTABLES = frozenset(
    {
        "cmd",
        "powershell",
        "pwsh",
        "bash",
        "sh",
        "zsh",
        "cat",
        "type",
        "gc",
        "get-content",
        "cp",
        "copy",
        "mv",
        "move",
        "rm",
        "del",
        "rmdir",
        "remove-item",
        "tar",
        "zip",
        "unzip",
        "curl",
        "wget",
        "iwr",
        "irm",
        "invoke-webrequest",
        "invoke-restmethod",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "docker",
        "wsl",
        "reg",
        "sc",
        "net",
        "certutil",
        "bitsadmin",
        "mshta",
        "rundll32",
        "chmod",
        "chown",
        "sudo",
        "su",
    }
)

_OVERRIDE_INTERPRETER_NAMES = frozenset({"python", "python3", "node"})
_SAFE_INTERPRETER_OVERRIDE_RE = re.compile(
    r"^(?:(?:\.venv[/\\](?:scripts|bin)[\\/])?(?:python3?|node)(?:\.exe)?)\s+"
    r"(?:-m\s+(?:unittest|pytest|py_compile)\b|--test\b|--version\b|-v\b|-V\b)",
    re.IGNORECASE,
)

REQUIRED_POLICY_KEYS = (
    "schemaVersion",
    "allowedCommandPrefixes",
    "askCommandPrefixes",
    "sensitiveFilePatterns",
    "sensitiveDirSegments",
    "circuitBreaker",
)

REQUIRED_CIRCUIT_BREAKER_KEYS = (
    "maxInvocationsPerTurn",
    "maxStopContinuations",
    "maxConsecutiveErrors",
    "maxIdenticalErrorRepeats",
    "maxCallsPerMinute",
    "maxWallClockSeconds",
)

# RT-08: Invisible / steganographic / BiDi Trojan Source Unicode ranges
_FORBIDDEN_UNICODE_EXACT = frozenset(
    {
        0x00AD,  # Soft hyphen
        0x034F,  # Combining grapheme joiner
        0x061C,  # Arabic letter mark
        0x180E,  # Mongolian vowel separator
        0x200B,  # Zero-width space
        0x200C,  # Zero-width non-joiner
        0x200D,  # Zero-width joiner
        0x200E,  # Left-to-right mark
        0x200F,  # Right-to-left mark
        0x2060,  # Word joiner
        0x2061,  # Function application
        0x2062,  # Invisible times
        0x2063,  # Invisible separator
        0x2064,  # Invisible plus
    }
)

# RT-07: Compiled secret redaction patterns (never persist raw secrets)
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED:PRIVATE_KEY_BLOCK]",
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    (
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED:GITHUB_PAT]",
    ),
    (
        re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED:API_SK_TOKEN]",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"),
        "[REDACTED:GOOGLE_API_KEY]",
    ),
    (
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "[REDACTED:SLACK_TOKEN]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED:JWT]",
    ),
    (
        re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{12,}\b"),
        r"\1 [REDACTED:AUTH_CREDENTIAL]",
    ),
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|STOREPASSWORD|KEYPASSWORD|KEYSTOREPASSWORD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*([:=])\s*['\"]?([^\s'\",;}{]{6,})['\"]?"
        ),
        r"\1\2[REDACTED:SECRET_VALUE]",
    ),
)

# RT-06: Normalization regexes for error signature stability
_ERR_NORM_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\d{4}-\d{2}-\d{2}[tT ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[zZ]|[+-]\d{2}:?\d{2})?"), "<TS>"),
    (re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"), "<TIME>"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<UUID>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    (re.compile(r"(?i)\b(pid|tid|process)[=:\s]+\d+\b"), r"\1=<PID>"),
    (re.compile(r"(?i)\bline\s+\d+\b"), "line <N>"),
    (re.compile(r":\d+(?::\d+)?\b"), ":<LOC>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|s|sec|seconds)\b", re.IGNORECASE), "<DUR>"),
    (re.compile(r"\s+"), " "),
)


def configure_utf8_stdio() -> None:
    """Force UTF-8 stdin/stdout to prevent Windows cp1252 crashes (RT-05)."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def read_bounded_json_stdin(max_bytes: int = DEFAULT_MAX_STDIN_BYTES) -> dict[str, Any]:
    """Read and parse a JSON object from stdin with a strict byte ceiling."""
    raw_bytes = sys.stdin.buffer.read(max_bytes + 1)
    if not raw_bytes:
        raise ValueError("Empty stdin payload")
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Stdin payload exceeds {max_bytes} byte safety limit")
    text = raw_bytes.decode("utf-8", errors="strict")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Hook payload root must be a JSON object")
    return data


def load_policy(policy_path: Path | None = None) -> dict[str, Any]:
    """Load and strictly validate policy.json; raises ValueError on invalid policy."""
    if policy_path is None:
        policy_path = Path(__file__).resolve().parent / "policy.json"
    if not policy_path.is_file():
        raise FileNotFoundError(f"Missing required policy file: {policy_path}")
    raw = policy_path.read_text(encoding="utf-8")
    policy = json.loads(raw)
    if not isinstance(policy, dict):
        raise ValueError("Policy root must be a JSON object")
    for key in REQUIRED_POLICY_KEYS:
        if key not in policy:
            raise ValueError(f"Policy missing required key: {key}")
    if not isinstance(policy["sensitiveFilePatterns"], list) or not policy["sensitiveFilePatterns"]:
        raise ValueError("Policy sensitiveFilePatterns must be a non-empty list")
    if not isinstance(policy["allowedCommandPrefixes"], list):
        raise ValueError("Policy allowedCommandPrefixes must be a list")
    cb = policy["circuitBreaker"]
    if not isinstance(cb, dict):
        raise ValueError("Policy circuitBreaker must be an object")
    for key in REQUIRED_CIRCUIT_BREAKER_KEYS:
        val = cb.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
            raise ValueError(f"Policy circuitBreaker.{key} must be a positive integer")
    return policy


def is_reparse_or_symlink_path(target: Path) -> bool:
    """Return True if target is a symlink, Windows NTFS junction/reparse point, or unstatable."""
    try:
        st = os.lstat(str(target))
    except OSError:
        return True
    import stat

    if stat.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400):
        return True
    return getattr(st, "st_reparse_tag", 0) in (0xA0000003, 0xA000000C)


_is_reparse_or_symlink_path = is_reparse_or_symlink_path


def _validate_override_allowed_prefix(pref: str, field_name: str, ask_cf: list[str], deny_cf: list[str]) -> None:
    if UNSAFE_PREFIX_CHARS_RE.search(pref):
        raise ValueError(f"Unsafe shell metacharacter in {field_name}: `{pref}`")
    stripped = pref.strip()
    low = stripped.casefold()
    first_tok = low.split()[0] if low.split() else ""
    first_base = Path(first_tok.replace("\\", "/")).name
    stem = first_base[:-4] if first_base.endswith(".exe") else first_base

    if stem in BLOCKED_OVERRIDE_BARE_EXECUTABLES:
        raise ValueError(f"{field_name} cannot allowlist generic shell/reader/network executable `{first_base}`.")
    if stem in _OVERRIDE_INTERPRETER_NAMES and not _SAFE_INTERPRETER_OVERRIDE_RE.match(stripped):
        raise ValueError(
            f"{field_name} interpreter prefix `{pref}` must specify a safe verification flag (-m unittest/pytest/py_compile, --test, --version)."
        )
    if any(low.startswith(a) or a.startswith(low) for a in ask_cf + deny_cf if a):
        raise ValueError(f"{field_name} `{pref}` conflicts with ask/deny policy.")


def _validate_str_list(raw: Any, field_name: str) -> list[str]:
    if not isinstance(raw, list) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ValueError(f"Policy override `{field_name}` must be a list of non-empty strings")
    return list(raw)


def apply_project_policy_override(base_policy: dict[str, Any], workspace: Path | None) -> dict[str, Any]:
    """Apply monotonic project-level `.agents/policy.override.json` (can only tighten or safely extend)."""
    merged = {k: (dict(v) if isinstance(v, dict) else (list(v) if isinstance(v, list) else v)) for k, v in base_policy.items()}
    merged.setdefault("deniedCommandPrefixes", [])
    if workspace is None:
        return merged

    agents_dir = workspace / ".agents"
    override_path = workspace / PROJECT_POLICY_OVERRIDE_REL
    if not override_path.exists():
        return merged
    if _is_reparse_or_symlink_path(agents_dir) or _is_reparse_or_symlink_path(override_path):
        raise ValueError("Project policy override cannot be a symlink or NTFS reparse point.")
    if not override_path.is_file():
        raise ValueError("Project policy override must be a regular file.")

    raw = override_path.read_text(encoding="utf-8")
    override = json.loads(raw)
    if not isinstance(override, dict):
        raise ValueError("Project policy override root must be a JSON object.")

    unknown = set(override.keys()) - ALLOWED_OVERRIDE_KEYS
    if unknown:
        raise ValueError(f"Forbidden or unknown keys in policy.override.json: {', '.join(sorted(unknown))}")

    def _merge_unique(target_key: str, extra: list[str]) -> None:
        existing = list(merged.get(target_key, []))
        seen = {x.casefold() for x in existing if isinstance(x, str)}
        for item in extra:
            if item.casefold() not in seen:
                existing.append(item)
                seen.add(item.casefold())
        merged[target_key] = existing

    if "extraSensitiveFilePatterns" in override:
        _merge_unique("sensitiveFilePatterns", _validate_str_list(override["extraSensitiveFilePatterns"], "extraSensitiveFilePatterns"))
    if "extraSensitiveDirSegments" in override:
        _merge_unique("sensitiveDirSegments", _validate_str_list(override["extraSensitiveDirSegments"], "extraSensitiveDirSegments"))
    if "extraAskCommandPrefixes" in override:
        _merge_unique("askCommandPrefixes", _validate_str_list(override["extraAskCommandPrefixes"], "extraAskCommandPrefixes"))
    if "extraDeniedCommandPrefixes" in override:
        _merge_unique("deniedCommandPrefixes", _validate_str_list(override["extraDeniedCommandPrefixes"], "extraDeniedCommandPrefixes"))

    if "extraAllowedCommandPrefixes" in override:
        extras = _validate_str_list(override["extraAllowedCommandPrefixes"], "extraAllowedCommandPrefixes")
        ask_cf = [p.strip().casefold() for p in merged.get("askCommandPrefixes", []) if isinstance(p, str)]
        deny_cf = [p.strip().casefold() for p in merged.get("deniedCommandPrefixes", []) if isinstance(p, str)]
        for pref in extras:
            _validate_override_allowed_prefix(pref, "extraAllowedCommandPrefixes", ask_cf, deny_cf)
        _merge_unique("allowedCommandPrefixes", extras)

    if "extraVerificationCommandPrefixes" in override:
        ver_extras = _validate_str_list(
            override["extraVerificationCommandPrefixes"], "extraVerificationCommandPrefixes"
        )
        ask_cf = [p.strip().casefold() for p in merged.get("askCommandPrefixes", []) if isinstance(p, str)]
        deny_cf = [p.strip().casefold() for p in merged.get("deniedCommandPrefixes", []) if isinstance(p, str)]
        for pref in ver_extras:
            _validate_override_allowed_prefix(pref, "extraVerificationCommandPrefixes", ask_cf, deny_cf)
        _merge_unique("verificationCommandPrefixes", ver_extras)
        _merge_unique("allowedCommandPrefixes", ver_extras)

    if "circuitBreaker" in override:
        cb_ov = override["circuitBreaker"]
        if not isinstance(cb_ov, dict):
            raise ValueError("Policy override `circuitBreaker` must be an object.")
        base_cb = dict(merged["circuitBreaker"])
        for key, val in cb_ov.items():
            if key not in base_cb:
                raise ValueError(f"Unknown circuitBreaker override key: `{key}`")
            if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                raise ValueError(f"Policy override circuitBreaker.{key} must be a positive integer.")
            # Monotonic tightening: project override can lower caps, never raise above base policy
            base_cb[key] = min(int(base_cb[key]), val)
        merged["circuitBreaker"] = base_cb

    return merged


def find_forbidden_unicode(text: str) -> list[tuple[int, int, str]]:
    """Return list of (index, codepoint, label) for forbidden invisible/BiDi chars (RT-08)."""
    findings: list[tuple[int, int, str]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            findings.append((idx, cp, "UNICODE_TAG"))
        elif 0xE0100 <= cp <= 0xE01EF:
            findings.append((idx, cp, "VARIATION_SELECTOR_SUPP"))
        elif 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            findings.append((idx, cp, "BIDI_CONTROL"))
        elif cp in _FORBIDDEN_UNICODE_EXACT:
            findings.append((idx, cp, "INVISIBLE_FORMAT"))
        elif cp == 0xFEFF and idx > 0:
            findings.append((idx, cp, "MID_STRING_BOM"))
        if len(findings) >= 10:
            break
    return findings


def redact_secrets(text: str) -> str:
    """Scrub known credential/secret patterns from text before any logging (RT-07)."""
    if not text:
        return ""
    out = text
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def normalize_error_signature(error_text: str) -> str:
    """Produce a stable SHA-256 fingerprint for error text ignoring dynamic noise (RT-06)."""
    cleaned = redact_secrets(error_text or "").strip().lower()
    for pattern, repl in _ERR_NORM_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:24]


def canonical_args_hash(args: Any) -> str:
    """Produce a deterministic SHA-256 hash of canonicalized tool arguments (RT-10)."""
    try:
        serialized = json.dumps(args, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    except TypeError:
        serialized = repr(args)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:24]


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def resolve_workspace_roots(payload: dict[str, Any]) -> list[Path]:
    """Extract canonical workspace root directories from hook payload."""
    roots: list[Path] = []
    raw_list = payload.get("workspacePaths")
    if isinstance(raw_list, list):
        for item in raw_list:
            if isinstance(item, str) and item.strip():
                roots.append(Path(os.path.realpath(item)))
    cwd_raw = payload.get("cwd")
    if not roots and isinstance(cwd_raw, str) and cwd_raw.strip():
        roots.append(Path(os.path.realpath(cwd_raw)))
    return roots


def get_primary_workspace(payload: dict[str, Any]) -> Path | None:
    roots = resolve_workspace_roots(payload)
    if roots:
        return roots[0]
    cwd_raw = payload.get("cwd")
    if isinstance(cwd_raw, str) and cwd_raw.strip():
        return Path(os.path.realpath(cwd_raw))
    return None


def resolve_git_dirs(workspace: Path) -> tuple[Path | None, Path | None]:
    """Locate .git dir (gitdir) and shared commondir (for worktrees) using pure stdlib."""
    cur = workspace
    for parent in (cur, *cur.parents):
        dot_git = parent / ".git"
        if dot_git.is_dir():
            return dot_git, dot_git
        if dot_git.is_file():
            try:
                content = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                return None, None
            if content.lower().startswith("gitdir:"):
                raw_target = content.split(":", 1)[1].strip()
                gitdir = Path(raw_target)
                if not gitdir.is_absolute():
                    gitdir = (parent / gitdir).resolve()
                commondir = gitdir
                commondir_file = gitdir / "commondir"
                if commondir_file.is_file():
                    try:
                        rel_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
                        if rel_common:
                            cd = Path(rel_common)
                            commondir = cd if cd.is_absolute() else (gitdir / cd).resolve()
                    except OSError:
                        pass
                return gitdir, commondir
    return None, None


def get_git_head_sha(workspace: Path | None) -> str:
    """Resolve current Git HEAD commit SHA without spawning a subprocess (RT-09)."""
    if workspace is None:
        return "NO_GIT"
    gitdir, commondir = resolve_git_dirs(workspace)
    if gitdir is None:
        return "NO_GIT"
    head_file = gitdir / "HEAD"
    if not head_file.is_file():
        return "NO_GIT"
    try:
        head_text = head_file.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return "NO_GIT"
    if not head_text:
        return "NO_GIT"
    if not head_text.startswith("ref:"):
        return head_text[:40]
    ref_name = head_text.split(":", 1)[1].strip()
    for base in (gitdir, commondir):
        if base is None:
            continue
        ref_path = base / ref_name
        if ref_path.is_file():
            try:
                sha = ref_path.read_text(encoding="utf-8", errors="replace").strip()
                if sha:
                    return sha[:40]
            except OSError:
                pass
        packed = base / "packed-refs"
        if packed.is_file():
            try:
                for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith("^"):
                        continue
                    parts = line.split(" ", 1)
                    if len(parts) == 2 and parts[1].strip() == ref_name:
                        return parts[0].strip()[:40]
            except OSError:
                pass
    return "UNBORN_HEAD"


_FINGERPRINT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".autonomous-state",
        ".agent-state",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        ".pytest_cache",
        "dist",
        "build",
        ".next",
        "target",
    }
)


def get_git_tree_fingerprint(workspace: Path | None, max_files: int = 5000) -> str:
    """Compute a fast stdlib-only fingerprint combining Git HEAD SHA and working-tree file stats."""
    head = get_git_head_sha(workspace)
    if workspace is None or not workspace.is_dir():
        return f"{head}:NONE"

    hasher = hashlib.sha256()
    count = 0
    for dirpath, dirnames, filenames in os.walk(workspace):
        safe_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in _FINGERPRINT_SKIP_DIRS:
                continue
            dpath = Path(dirpath) / d
            if not is_reparse_or_symlink_path(dpath):
                safe_dirs.append(d)
        dirnames[:] = safe_dirs

        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if is_reparse_or_symlink_path(fpath):
                continue
            try:
                st = os.lstat(str(fpath))
                rel = fpath.relative_to(workspace).as_posix()
            except (OSError, ValueError):
                continue
            hasher.update(f"{rel}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8", errors="replace"))
            count += 1
            if count >= max_files:
                hasher.update(b"TRUNCATED\n")
                return f"{head}:{hasher.hexdigest()[:16]}"

    return f"{head}:{hasher.hexdigest()[:16]}"


def ensure_state_dir(workspace: Path) -> Path:
    """Ensure .autonomous-state exists with an internal .gitignore preventing accidental commits."""
    state_dir = workspace / STATE_DIR_NAME
    state_dir.mkdir(parents=True, exist_ok=True)
    gi = state_dir / ".gitignore"
    if not gi.exists():
        try:
            gi.write_text("# Auto-generated by autonomous-core; never commit runtime state.\n*\n", encoding="utf-8")
        except OSError:
            pass
    return state_dir


@contextlib.contextmanager
def file_lock(lock_path: Path, timeout_sec: float = 5.0) -> Iterator[None]:
    """Cross-platform advisory file lock (msvcrt on Windows, fcntl on POSIX) (RT-06)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+b")
    acquired = False
    deadline = time.monotonic() + timeout_sec
    try:
        if os.name == "nt":
            fh.seek(0)
            if fh.tell() == 0 and lock_path.stat().st_size == 0:
                fh.write(b"0")
                fh.flush()
            while True:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    acquired = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring lock {lock_path}")
                    time.sleep(0.02)
        else:
            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring lock {lock_path}")
                    time.sleep(0.02)
        yield
    finally:
        if acquired:
            try:
                if os.name == "nt":
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def atomic_write_json(target: Path, data: dict[str, Any]) -> None:
    """Write JSON atomically via temp file + fsync + os.replace (RT-06)."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(data, fh, indent=2, sort_keys=True, ensure_ascii=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def locked_state_update(
    workspace: Path,
    updater: Callable[[dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    """Atomically read-modify-write loop_state.json under cross-platform lock."""
    state_dir = ensure_state_dir(workspace)
    state_path = state_dir / LOOP_STATE_NAME
    lock_path = state_dir / STATE_LOCK_NAME
    with file_lock(lock_path):
        if state_path.is_file():
            raw = state_path.read_text(encoding="utf-8")
            current = json.loads(raw)
            if not isinstance(current, dict):
                raise ValueError("Corrupt loop_state.json: root is not an object")
        else:
            current = {}
        updated = updater(current)
        atomic_write_json(state_path, updated)
        return updated


def append_audit_record(workspace: Path, record: dict[str, Any], max_bytes: int = DEFAULT_MAX_STDIN_BYTES) -> None:
    """Append a single redacted JSONL audit entry with size-bounded rotation (RT-07)."""
    state_dir = ensure_state_dir(workspace)
    log_path = state_dir / AUDIT_LOG_NAME
    lock_path = state_dir / STATE_LOCK_NAME
    line = json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n"
    with file_lock(lock_path):
        if log_path.is_file() and log_path.stat().st_size + len(line.encode("utf-8")) > max_bytes:
            rotated = state_dir / f"{AUDIT_LOG_NAME}.1"
            try:
                os.replace(log_path, rotated)
            except OSError:
                pass
        with open(log_path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line)
            fh.flush()


def read_emergency_stop(workspace: Path | None) -> dict[str, Any] | None:
    """Return emergency stop metadata if `.autonomous-state/emergency_stop.flag` is active."""
    if workspace is None:
        return None
    flag_path = workspace / STATE_DIR_NAME / EMERGENCY_STOP_NAME
    if not flag_path.exists():
        return None
    try:
        data = json.loads(flag_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {
                "active": True,
                "reason": redact_secrets(str(data.get("reason") or "Stopped by operator via Mission Control."))[:200],
                "stoppedAt": str(data.get("stoppedAt") or ""),
            }
    except Exception:
        pass
    return {
        "active": True,
        "reason": "Emergency stop flag is present (fail-closed).",
        "stoppedAt": "",
    }


def write_emergency_stop(workspace: Path, reason: str = "Stopped by operator via Mission Control.") -> dict[str, Any]:
    """Activate emergency stop atomically and latch loop_state.json."""
    state_dir = ensure_state_dir(workspace)
    flag_path = state_dir / EMERGENCY_STOP_NAME
    lock_path = state_dir / STATE_LOCK_NAME
    clean_reason = redact_secrets(reason.strip() or "Stopped by operator via Mission Control.")[:200]
    payload = {
        "active": True,
        "reason": clean_reason,
        "stoppedAt": utc_now_iso(),
    }
    with file_lock(lock_path):
        atomic_write_json(flag_path, payload)
    return payload


def clear_emergency_stop(workspace: Path) -> bool:
    """Clear emergency stop flag and reset tripped latches so operator can resume."""
    state_dir = ensure_state_dir(workspace)
    flag_path = state_dir / EMERGENCY_STOP_NAME
    state_path = state_dir / LOOP_STATE_NAME
    lock_path = state_dir / STATE_LOCK_NAME
    removed = False
    with file_lock(lock_path):
        if flag_path.exists():
            flag_path.unlink(missing_ok=True)
            removed = True
        if state_path.is_file():
            try:
                cur = json.loads(state_path.read_text(encoding="utf-8"))
                if isinstance(cur, dict):
                    cur["tripped"] = False
                    cur["tripReason"] = ""
                    agents = cur.get("agents")
                    if isinstance(agents, dict):
                        for agent_obj in agents.values():
                            if isinstance(agent_obj, dict):
                                agent_obj["tripped"] = False
                                agent_obj["tripReason"] = ""
                    atomic_write_json(state_path, cur)
            except Exception:
                pass
    return removed
