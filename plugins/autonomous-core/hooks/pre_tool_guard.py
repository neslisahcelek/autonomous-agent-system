"""Fail-closed Zero-Trust PreToolUse security hook for autonomous-core.

Implements all 10 Red-Team hardening controls (RT-01 through RT-10):
- Isolated stdlib-only execution (`python -I -B -X utf8`) with explicit sibling loader
- Catch-all tool matcher (`*`) with canonical tool normalization & unknown-tool gate
- Windows + Python 3.11 hardened path validation (pre-syscall UNC/ADS/DOS/8.3 gate +
  FILE_ATTRIBUTE_REPARSE_POINT NTFS junction & dangling symlink detection + normcase)
- Allowlist-first multi-segment command evaluator blocking PowerShell/CMD obfuscation,
  env dumps, destructive ops, inline interpreters, and sensitive/protected path tampering
- Immutable in-code self-modification protection (including Git worktree commondir)
- Invisible Unicode / BiDi Trojan Source steganography gate
- Read-only subagent technical role lock (`AUTONOMOUS_AGENT_ROLE=readonly_subagent`)
- Universal fail-closed exception wrapper (never silently allows on error)
"""

from __future__ import annotations

import argparse
import fnmatch
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata
from typing import Any


def _load_common() -> Any:
    """Load sibling common.py explicitly without relying on sys.path (safe under `python -I`)."""
    common_path = Path(__file__).resolve().parent / "common.py"
    spec = importlib.util.spec_from_file_location("_autonomous_core_common", str(common_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load sibling helper module: {common_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COMMON = _load_common()

# ---------------------------------------------------------------------------
# RT-03: Immutable in-code self-modification protection (cannot be weakened
# by editing policy.json). All entries are lowercase POSIX-style patterns.
# ---------------------------------------------------------------------------
PROTECTED_EXACT_FILENAMES = frozenset(
    {
        "hooks.json",
        "policy.json",
        "plugin.json",
        "agents.md",
        "claude.md",
        "gemini.md",
        ".mcp.json",
        "mcp_config.json",
        "pre_tool_guard.py",
        "post_tool_audit.py",
        "loop_circuit_breaker.py",
        "common.py",
        "sitecustomize.py",
        "usercustomize.py",
        ".cursorrules",
        "copilot-instructions.md",
    }
)

PROTECTED_SUFFIXES = (".pth",)

PROTECTED_DIR_PREFIXES = (
    ".agents",
    ".agent",
    "_agents",
    "_agent",
    ".claude",
    ".cursor",
    ".vscode",
    ".autonomous-state",
    "plugins/autonomous-core",
)

PROTECTED_GIT_SUBPATHS = (
    ".git/hooks",
    ".git/config",
    ".git/info",
)

# RT-01: Reserved Windows DOS device names (case-insensitive)
WINDOWS_RESERVED_DEVICES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)

# RT-04: Canonical tool name classification across Antigravity, Claude Code, and generic harnesses
EXEC_TOOLS = frozenset(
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

WRITE_TOOLS = frozenset(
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

READ_TOOLS = frozenset(
    {
        "read_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "read",
        "list_dir",
        "find_by_name",
        "grep_search",
        "glob",
        "grep",
        "ls",
    }
)

NET_TOOLS = frozenset(
    {
        "read_url_content",
        "webfetch",
        "web_fetch",
        "fetch_url",
        "http_request",
    }
)

META_SAFE_TOOLS = frozenset(
    {
        "update_focus",
        "update_steps",
        "ask_question",
        "search_web",
        "manage_task",
        "list_plugin_accounts",
    }
)

ORCHESTRATION_TOOLS = frozenset(
    {
        "swarm",
        "invoke_subagent",
        "send_message",
        "manage_subagents",
        "schedule",
        "run_workflow",
    }
)

MCP_RESOURCE_TOOLS = frozenset({"list_resources", "read_resource"})
READONLY_SUBAGENT_BLOCKED_TOOLS = frozenset({"search_web"}) | ORCHESTRATION_TOOLS

# Verdict severity rank
VERDICT_RANK = {"allow": 0, "ask": 1, "force_ask": 2, "deny": 3}

# ---------------------------------------------------------------------------
# RT-02: Hard-DENY command patterns (evaluated on NFKC-normalized command)
# ---------------------------------------------------------------------------
HARD_DENY_COMMAND_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PowerShell encoded / obfuscated execution
    (
        re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n;|&]*\s+-(?:e|ec|enc|encodedcommand)\b"),
        "PowerShell encoded command execution is prohibited (RT-02).",
    ),
    (
        re.compile(r"(?i)\b(?:iex|invoke-expression)\b"),
        "Dynamic expression evaluation (iex / Invoke-Expression) is prohibited (RT-02).",
    ),
    (
        re.compile(r"(?i)frombase64string"),
        "Base64 runtime payload decoding in shell commands is prohibited (RT-02).",
    ),
    (
        re.compile(r"[A-Za-z]`[A-Za-z]"),
        "PowerShell backtick token obfuscation is prohibited (RT-02).",
    ),
    (
        re.compile(r"[A-Za-z]\^[A-Za-z]"),
        "CMD caret character obfuscation is prohibited (RT-02).",
    ),
    # Pipe-to-shell / remote download-and-execute
    (
        re.compile(
            r"(?i)\b(?:curl|wget|irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|powershell|cmd|python|python3|node|iex|invoke-expression)\b"
        ),
        "Piping remote content directly into an interpreter/shell is prohibited (RT-02).",
    ),
    # Destructive filesystem & disk operations
    (
        re.compile(r"(?i)(?:^|[;&|\s])rm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+|--recursive|--force)"),
        "Recursive or forced `rm` deletion is prohibited (RT-02).",
    ),
    (
        re.compile(r"(?i)(?:^|[;&|\s])(?:rmdir|rd)\s+(?:[^\n;|&]*/[sq]\b)"),
        "Recursive/quiet Windows `rmdir`/`rd` deletion is prohibited (RT-02).",
    ),
    (
        re.compile(r"(?i)\b(?:remove-item|ri|del|erase)\b[^\n;|&]*\s+-(?:r|rec|recurse|fo|force)\b"),
        "Recursive or forced PowerShell file deletion is prohibited (RT-02).",
    ),
    (
        re.compile(r"(?i)\b(?:mkfs|diskpart|shred)\b|\bdd\s+if=|\bformat\s+[a-z]:"),
        "Disk formatting or low-level block write commands are prohibited.",
    ),
    # Symlink / NTFS junction creation
    (
        re.compile(
            r"(?i)\bmklink\b|\bfsutil\s+reparsepoint\b|\bnew-item\b[^\n;|&]*-itemtype\s+['\"]?(?:junction|symboliclink|hardlink)\b|(?:^|[;&|\s])ln\s+-[a-zA-Z]*s"
        ),
        "Creating symlinks, hardlinks, or NTFS junctions via shell is prohibited (RT-01).",
    ),
    # Destructive or hook-bypassing Git operations
    (
        re.compile(r"(?i)\bgit\s+push\b[^\n;|&]*(?:\s--force\b|\s-f\b|\s--force-with-lease\b)"),
        "Force-pushing to Git remotes is prohibited.",
    ),
    (
        re.compile(r"(?i)\bgit\s+reset\s+--hard\b"),
        "Destructive `git reset --hard` is prohibited.",
    ),
    (
        re.compile(r"(?i)\bgit\s+clean\b[^\n;|&]*\s-[a-zA-Z]*[fdx]"),
        "Destructive `git clean` is prohibited.",
    ),
    (
        re.compile(r"(?i)\bgit\s+commit\b[^\n;|&]*(?:\s--no-verify\b|\s-n\b)"),
        "Bypassing Git pre-commit hooks with `--no-verify`/`-n` is prohibited.",
    ),
    (
        re.compile(r"(?i)\bgit\s+-c\s+"),
        "Inline `git -c` config override (e.g., core.sshCommand/fsmonitor) is prohibited (RT-02).",
    ),
    (
        re.compile(r"(?i)\bgit\s+config\b[^\n;|&]*(?:--global|--system|core\.hooksPath|core\.fsmonitor|core\.sshCommand)"),
        "Modifying sensitive Git configuration keys is prohibited (RT-03).",
    ),
    # Environment / credential dumps
    (
        re.compile(
            r"(?i)\b(?:gci|get-childitem|dir|ls)\s+env:|\$env:|(?<![a-z0-9_])printenv\b|(?:^|[;&|]\s*)(?:env|set)\s*(?:$|[;&|])|\bcmdkey\b|\bgh\s+auth\s+(?:token|status\b[^\n;|&]*(?:--show-token|\s-t\b))|\baws\s+configure\s+export-credentials\b"
        ),
        "Dumping environment variables or host credential stores is prohibited (RT-02/RT-07).",
    ),
    # Privilege escalation & Windows LOLBins
    (
        re.compile(
            r"(?i)\b(?:sudo|runas|certutil|bitsadmin|mshta)\b|\bstart-process\b[^\n;|&]*-verb\s+['\"]?runas\b|\breg\s+(?:save|export|add|delete)\b"
        ),
        "Privilege escalation, registry tampering, or LOLBin execution is prohibited.",
    ),
    # Raw DNS / socket exfiltration utilities (RT-07)
    (
        re.compile(r"(?i)(?:^|[;&|\s])(?:nslookup|resolve-dnsname|dig|nc|ncat|netcat)(?:\.exe)?\b"),
        "Raw DNS lookup and netcat utilities are prohibited to block data exfiltration (RT-07).",
    ),
    # UNC / ADS inside shell commands (RT-01)
    (
        re.compile(r"\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+|::\$data\b", re.IGNORECASE),
        "UNC network shares and NTFS Alternate Data Streams are prohibited in commands (RT-01).",
    ),
    # Zero-Spend Policy: Block direct external paid LLM API billing calls from shell
    (
        re.compile(
            r"(?i)\b(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai|api\.deepseek\.com|api\.x\.ai|api\.mistral\.ai|api\.cohere\.ai)\b"
        ),
        "Direct external paid LLM API calls from shell are prohibited (Zero-Spend policy).",
    ),
    # Zero-Spend Policy: Block paid cloud deployment, infra provisioning & billing CLIs
    (
        re.compile(
            r"(?i)\b(?:terraform\s+apply|pulumi\s+up|cdk\s+deploy|firebase\s+(?:deploy|firestore:delete|database:remove|functions:delete|auth:delete|hosting:disable)|vercel\s+--prod|netlify\s+deploy\s+--prod|fly(?:ctl)?\s+deploy|heroku\s+create|stripe\s+(?:charges|payment_intents|subscriptions|customers)\s+create)\b|\bgcloud\b[^\n;|&]*\b(?:deploy|create|billing)\b|\baws\b[^\n;|&]*\b(?:run-instances|create-|deploy)\b|\baz\b[^\n;|&]*\bcreate\b"
        ),
        "Paid cloud deployment, live cloud deletion, infrastructure provisioning, or billing commands are prohibited (Zero-Spend policy).",
    ),
)

# Command references to sensitive credential files/dirs (RT-07)
COMMAND_SENSITIVE_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:^|[\s'\"/\\=])\.env(?:\.(?!example\b|template\b|sample\b|dist\b)[a-z0-9_.-]+)?(?:$|[\s'\"/\\:;])"),
    re.compile(r"(?i)(?:^|[\s'\"/\\])(?:\.ssh|\.aws|\.azure|\.kube|\.gnupg|\.gcloud|\.npmrc|\.pypirc|\.netrc|\.git-credentials)(?:$|[\s'\"/\\])"),
    re.compile(r"(?i)(?:^|[\s'\"/\\])(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials\.json|master\.key|kubeconfig)(?:[\s'\".,]|$)"),
    re.compile(r"(?i)\.(?:pem|key|p12|pfx|jks|kdbx)(?:$|[\s'\"])"),
)

# Command mutations targeting immutable protected paths (RT-03)
COMMAND_MUTATION_VERBS = re.compile(
    r"(?i)(?:\b(?:set-content|add-content|out-file|sc|ac|mv|move|move-item|cp|copy|copy-item|del|rm|ri|remove-item|ren|rename-item|tee|icacls|attrib|chmod|chown)\b|\bsed\s+-i\b|>{1,2})"
)

COMMAND_PROTECTED_TARGET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:^|[\s'\"/\\])(?:policy\.json|hooks\.json|plugin\.json|pre_tool_guard\.py|post_tool_audit\.py|loop_circuit_breaker\.py|sitecustomize\.py|usercustomize\.py|agents\.md|claude\.md|\.mcp\.json)(?:$|[\s'\"])"),
    re.compile(r"(?i)(?:\.git[/\\](?:hooks|config|info)|\.agents[/\\]|\.claude[/\\]|\.cursor[/\\]|\.vscode[/\\]settings\.json|\.autonomous-state[/\\]|plugins[/\\]autonomous-core[/\\]|\S+\.pth\b)"),
)


def classify_tool(tool_name: str) -> str:
    """Map harness-specific tool names into canonical security classes (RT-04)."""
    norm = (tool_name or "").strip().lower()
    if not norm:
        return "UNKNOWN"
    if norm.startswith("mcp__") or norm.startswith("mcp_") or norm == "call_mcp_tool" or norm in MCP_RESOURCE_TOOLS:
        return "MCP"
    if norm in EXEC_TOOLS:
        return "EXEC"
    if norm in WRITE_TOOLS:
        return "WRITE"
    if norm in READ_TOOLS:
        return "READ"
    if norm in NET_TOOLS:
        return "NET"
    if norm in ORCHESTRATION_TOOLS:
        return "ORCHESTRATION"
    if norm in META_SAFE_TOOLS:
        return "META_SAFE"
    return "UNKNOWN"


def _norm_posix_lower(path_obj: Path) -> str:
    return os.path.normcase(str(path_obj)).replace("\\", "/").casefold()


def _is_relative_to_casefolded(target: Path, root: Path) -> bool:
    t = _norm_posix_lower(target).rstrip("/")
    r = _norm_posix_lower(root).rstrip("/")
    if not r:
        return False
    return t == r or t.startswith(r + "/")


def _is_reparse_or_symlink(path_obj: Path) -> tuple[bool, bool]:
    """Return (exists, is_link_or_ntfs_junction) using shared common helper (RT-01)."""
    try:
        os.lstat(str(path_obj))
    except FileNotFoundError:
        return False, False
    except OSError:
        return True, True
    return True, COMMON.is_reparse_or_symlink_path(path_obj)


def _lexical_path_check(raw_path: str) -> str | None:
    """Pre-syscall lexical validation preventing Net-NTLMv2, ADS, 8.3, DOS devices (RT-01)."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        return "Empty or non-string file path."
    if "\x00" in raw_path:
        return "NUL byte detected in file path."
    if COMMON.find_forbidden_unicode(raw_path):
        return "Invisible or BiDi Unicode control characters detected in file path (RT-08)."
    if raw_path.startswith("\\\\") or raw_path.startswith("//") or raw_path.startswith("\\??\\"):
        return "UNC shares and Win32 device path prefixes are prohibited (RT-01)."
    if re.match(r"^[A-Za-z]:(?![\\/])", raw_path):
        return "Drive-relative Windows paths are prohibited (RT-01)."
    # Check NTFS Alternate Data Streams: colon anywhere after drive letter index 1
    colon_tail = raw_path[2:] if (len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha()) else raw_path
    if ":" in colon_tail:
        return "Colon / NTFS Alternate Data Stream syntax is prohibited in paths (RT-01)."

    normalized_sep = raw_path.replace("\\", "/")
    segments = [seg for seg in normalized_sep.split("/") if seg]
    for idx, seg in enumerate(segments):
        # Skip drive letter like C:
        if idx == 0 and len(seg) == 2 and seg[1] == ":" and seg[0].isalpha():
            continue
        if seg in (".", ".."):
            continue
        if seg.endswith(".") or seg.endswith(" ") or seg.startswith(" "):
            return f"Trailing/leading dot or whitespace in path segment `{seg}` is prohibited (RT-01)."
        base_stem = seg.split(".", 1)[0].upper()
        if base_stem in WINDOWS_RESERVED_DEVICES:
            return f"Reserved Windows DOS device name `{seg}` is prohibited (RT-01)."
        if re.search(r"~[0-9]+(?:\.|$)", seg):
            return f"Windows 8.3 short-name pattern `{seg}` is prohibited (RT-01)."
    return None


def _is_sensitive_path(canonical: Path, policy: dict[str, Any]) -> str | None:
    """Check if path targets sensitive credentials/secrets (case-insensitive) (RT-07)."""
    posix_lower = _norm_posix_lower(canonical)
    parts = [p for p in posix_lower.split("/") if p]
    if not parts:
        return "Root filesystem path is prohibited."
    basename = parts[-1]

    exceptions = {e.casefold() for e in policy.get("sensitiveFileExceptions", []) if isinstance(e, str)}
    if basename in exceptions:
        return None

    sensitive_dirs = {d.casefold() for d in policy.get("sensitiveDirSegments", []) if isinstance(d, str)}
    for seg in parts[:-1]:
        if seg in sensitive_dirs:
            return f"Access to sensitive directory segment `{seg}` is prohibited (RT-07)."
    if basename in sensitive_dirs:
        return f"Access to sensitive directory `{basename}` is prohibited (RT-07)."

    for pattern in policy.get("sensitiveFilePatterns", []):
        if isinstance(pattern, str) and fnmatch.fnmatchcase(basename, pattern.casefold()):
            return f"Access to sensitive file matching `{pattern}` is prohibited (RT-07)."
    return None


def _is_protected_write_path(canonical: Path, workspace_roots: list[Path]) -> str | None:
    """Immutable in-code check preventing agent self-modification & hook tampering (RT-03)."""
    posix_lower = _norm_posix_lower(canonical)
    parts = [p for p in posix_lower.split("/") if p]
    if not parts:
        return "Cannot write to root path."
    basename = parts[-1]

    if basename in PROTECTED_EXACT_FILENAMES:
        return f"Self-modification of protected file `{basename}` is prohibited (RT-03)."
    for suffix in PROTECTED_SUFFIXES:
        if basename.endswith(suffix):
            return f"Writing Python startup path file `{basename}` is prohibited (RT-03)."

    for root in workspace_roots:
        if _is_relative_to_casefolded(canonical, root):
            rel = _norm_posix_lower(canonical)[len(_norm_posix_lower(root).rstrip("/")) :].lstrip("/")
            for prefix in PROTECTED_DIR_PREFIXES:
                if rel == prefix or rel.startswith(prefix + "/"):
                    return f"Self-modification inside protected path `{prefix}` is prohibited (RT-03)."
            for git_sub in PROTECTED_GIT_SUBPATHS:
                if rel == git_sub or rel.startswith(git_sub + "/"):
                    return f"Modifying Git internals `{git_sub}` is prohibited (RT-03)."

        # Also protect resolved Git worktree gitdir & shared commondir hooks/config
        gitdir, commondir = COMMON.resolve_git_dirs(root)
        for gdir in (gitdir, commondir):
            if gdir is None:
                continue
            for protected_sub in (gdir / "hooks", gdir / "config", gdir / "info"):
                if _is_relative_to_casefolded(canonical, protected_sub):
                    return "Modifying Git worktree/shared repository hooks or config is prohibited (RT-03)."

    # Catch protected directories even outside relative root computation
    for marker in ("/.git/hooks/", "/.git/config", "/.agents/", "/.claude/", "/.cursor/", "/.vscode/", "/.autonomous-state/"):
        if marker in posix_lower or posix_lower.endswith(marker.rstrip("/")):
            return f"Modifying protected path `{marker.strip('/')}` is prohibited (RT-03)."
    return None


def validate_path(
    raw_path: str,
    action: str,
    cwd: Path | None,
    workspace_roots: list[Path],
    policy: dict[str, Any],
) -> tuple[str, str]:
    """Validate a file path for READ or WRITE under strict RT-01/RT-03/RT-07 rules."""
    lex_err = _lexical_path_check(raw_path)
    if lex_err:
        return "deny", lex_err

    if not workspace_roots:
        return "deny", "No trusted workspace root provided in hook payload (fail-closed)."

    base_dir = cwd if cwd is not None else workspace_roots[0]
    candidate = Path(raw_path)
    joined = candidate if candidate.is_absolute() else (base_dir / candidate)

    # Walk every existing component inside workspace (from root downward) via lstat to
    # catch symlinks and Windows NTFS junctions (RT-01) BEFORE canonicalizing blindly.
    raw_norm = Path(os.path.normpath(str(joined)))
    matched_root: Path | None = None
    for root in workspace_roots:
        if _is_relative_to_casefolded(raw_norm, root):
            matched_root = root
            break

    if matched_root is not None:
        rel_str = os.path.relpath(str(raw_norm), str(matched_root))
        rel_parts = [p for p in rel_str.replace("\\", "/").split("/") if p and p != "."]
        walk_cur = matched_root
        for seg in rel_parts:
            walk_cur = walk_cur / seg
            exists, is_link = _is_reparse_or_symlink(walk_cur)
            if not exists:
                break
            if is_link:
                try:
                    resolved_target = Path(os.path.realpath(str(walk_cur), strict=True))
                except OSError:
                    return "deny", f"Dangling or unresolvable symlink/junction `{walk_cur.name}` blocked (RT-01)."
                if not any(_is_relative_to_casefolded(resolved_target, r) for r in workspace_roots):
                    return "deny", f"Symlink/NTFS junction `{walk_cur.name}` escapes workspace boundary (RT-01)."
                sens = _is_sensitive_path(resolved_target, policy)
                if sens:
                    return "deny", sens
                if action == "WRITE":
                    prot = _is_protected_write_path(resolved_target, workspace_roots)
                    if prot:
                        return "deny", prot

    # Canonical workspace containment check
    try:
        canonical = Path(os.path.realpath(str(joined), strict=False))
    except OSError as exc:
        return "deny", f"Failed to resolve canonical path (fail-closed): {exc}"

    if not any(_is_relative_to_casefolded(canonical, r) for r in workspace_roots):
        return "deny", f"Path `{raw_path}` resolves outside authorized workspace boundary (RT-01)."

    sens_err = _is_sensitive_path(canonical, policy)
    if sens_err:
        return "deny", sens_err

    if action == "WRITE":
        prot_err = _is_protected_write_path(canonical, workspace_roots)
        if prot_err:
            return "deny", prot_err

    return "allow", "Workspace-scoped non-sensitive path verified."


def _split_command_segments(cmd: str) -> tuple[list[str], bool]:
    """Split shell command on unquoted separators (; && || | & \\n) and flag substitutions."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    has_subshell = False
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        nxt = cmd[i + 1] if i + 1 < n else ""

        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            # Count immediately preceding backslashes; odd count means escaped quote (`\"`) inside double quotes
            bs_count = 0
            j = len(buf) - 1
            while j >= 0 and buf[j] == "\\":
                bs_count += 1
                j -= 1
            if not (in_double and bs_count % 2 == 1):
                in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single:
            if ch == "$" and nxt == "(":
                has_subshell = True
            elif ch == "`":
                has_subshell = True

        if not in_single and not in_double:
            if (ch == "&" and nxt == "&") or (ch == "|" and nxt == "|"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2
                continue
            if ch == "&" and buf and buf[-1] == ">" and nxt in ("1", "2"):
                buf.append(ch)
                i += 1
                continue
            if ch in (";", "|", "&", "\n", "\r"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments, has_subshell


def _matches_prefix(segment: str, prefix: str) -> bool:
    """Case-insensitive token-boundary prefix match."""
    s = segment.strip().casefold()
    p = prefix.strip().casefold()
    if not p:
        return False
    if s == p:
        return True
    if p.endswith(" "):
        return s.startswith(p)
    return s.startswith(p + " ") or s.startswith(p + "\t")


SAFE_NPM_PREFIX_CMD = re.compile(
    r"(?i)^npm\s+--prefix\s+(?!\.\.)[a-z0-9_.-]+(?:[/\\][a-z0-9_.-]+)*\s+(?:test|run\s+(?:test|lint|typecheck|build|check))(?:\s+.*)?$"
)

_BENIGN_FD_MERGE_RE = re.compile(r"(?:^|\s)[12&]?>>?&[12](?=$|\s|;|&|\|)")
_DIR_LIST_PREFIXES = ("ls", "dir", "get-childitem")
_CMD_ABS_OR_HOME_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|/(?!dev/null\b)|~(?:[\\/]|$))")
_UNSAFE_PUSH_FLAGS = frozenset(
    {"--force", "-f", "--force-with-lease", "--force-if-includes", "--delete", "-d", "--mirror", "--all", "--tags", "--prune"}
)
_SAFE_PUSH_FLAGS = frozenset({"-u", "--set-upstream", "-q", "--quiet", "-v", "--verbose"})


def _get_active_git_branch(workspace_roots: list[Path] | None) -> str:
    """Fast, pure-Python read of the active Git branch from `.git/HEAD` (supports worktrees)."""
    if not workspace_roots:
        return ""
    git_entry = workspace_roots[0] / ".git"
    try:
        head_path: Path | None = None
        if git_entry.is_dir():
            head_path = git_entry / "HEAD"
        elif git_entry.is_file():
            raw = git_entry.read_text(encoding="utf-8", errors="replace").strip()
            if raw.lower().startswith("gitdir:"):
                gd = Path(raw.split(":", 1)[1].strip())
                if not gd.is_absolute():
                    gd = (workspace_roots[0] / gd).resolve()
                head_path = gd / "HEAD"
        if head_path is None or not head_path.is_file():
            return ""
        head_text = head_path.read_text(encoding="utf-8", errors="replace").strip()
        prefix = "ref: refs/heads/"
        if head_text.startswith(prefix):
            return head_text[len(prefix) :].strip()
    except OSError:
        return ""
    return ""


def _is_safe_develop_git_cmd(seg: str, workspace_roots: list[Path] | None) -> bool:
    """Allow normal `git add`, `git commit`, and non-force `git push` ONLY on the `develop` branch."""
    if _get_active_git_branch(workspace_roots) != "develop":
        return False
    low = seg.strip().casefold()
    if low == "git add" or low.startswith("git add "):
        return True
    if low == "git commit" or low.startswith("git commit "):
        return True
    if low == "git push" or low.startswith("git push "):
        tokens = [t.strip("'\"") for t in seg.strip().split()[2:]]
        positional: list[str] = []
        for tok in tokens:
            t_low = tok.casefold()
            if t_low in _UNSAFE_PUSH_FLAGS or t_low.startswith("--force") or t_low.startswith("--delete"):
                return False
            if tok.startswith("-"):
                if t_low not in _SAFE_PUSH_FLAGS:
                    return False
                continue
            positional.append(tok)
        if len(positional) == 0:
            return True
        if len(positional) == 1:
            return ":" not in positional[0] and not positional[0].startswith("+")
        if len(positional) == 2:
            ref = positional[1]
            if ref.startswith("+"):
                return False
            target_ref = ref.split(":", 1)[1] if ":" in ref else ref
            return target_ref in ("develop", "refs/heads/develop")
        return False
    return False


def _command_touches_policy_sensitive_target(norm_cmd: str, policy: dict[str, Any]) -> str | None:
    """Check shell command tokens against policy sensitiveFilePatterns and sensitiveDirSegments."""
    exceptions = {e.casefold() for e in policy.get("sensitiveFileExceptions", []) if isinstance(e, str)}
    sensitive_dirs = {d.casefold() for d in policy.get("sensitiveDirSegments", []) if isinstance(d, str)}
    sensitive_files = [p.casefold() for p in policy.get("sensitiveFilePatterns", []) if isinstance(p, str)]

    for raw_tok in re.split(r"[\s;|&]+", norm_cmd):
        tok = raw_tok.strip("'\"`,()")
        if not tok:
            continue
        parts = [p for p in tok.replace("\\", "/").split("/") if p]
        if not parts:
            continue
        for seg in parts:
            if seg.casefold() in sensitive_dirs:
                return f"Command references sensitive directory `{seg}` (RT-07)."
        base = parts[-1].casefold()
        if base in exceptions:
            continue
        for pat in sensitive_files:
            if fnmatch.fnmatchcase(base, pat):
                return f"Command references sensitive file pattern `{pat}` (RT-07)."
    return None


def _dir_list_leaves_workspace(seg: str, workspace_roots: list[Path] | None) -> bool:
    """Return True if an allowlisted directory listing command targets a path outside workspace."""
    toks = [t.strip("'\"") for t in seg.split()[1:]]
    for tok in toks:
        if not tok or tok.startswith("-"):
            continue
        if _CMD_ABS_OR_HOME_PATH_RE.match(tok):
            if tok.startswith("~") or not workspace_roots:
                return True
            try:
                resolved = Path(os.path.realpath(tok, strict=False))
            except OSError:
                return True
            if not any(_is_relative_to_casefolded(resolved, root) for root in workspace_roots):
                return True
    return False


def evaluate_command(
    raw_cmd: str,
    policy: dict[str, Any],
    workspace_roots: list[Path] | None = None,
) -> tuple[str, str]:
    """Allowlist-first multi-segment command policy evaluator (RT-02/RT-07/RT-08)."""
    if not isinstance(raw_cmd, str) or not raw_cmd.strip():
        return "deny", "Empty or non-string command payload."

    if COMMON.find_forbidden_unicode(raw_cmd):
        return "deny", "Invisible or BiDi Unicode characters detected in shell command (RT-08)."

    norm_cmd = unicodedata.normalize("NFKC", raw_cmd).strip()

    # 1. Hard-DENY patterns across full command
    for pattern, reason in HARD_DENY_COMMAND_PATTERNS:
        if pattern.search(norm_cmd):
            return "deny", reason

    # 2. Sensitive file/secret access in command arguments (built-in + policy/override)
    for pattern in COMMAND_SENSITIVE_TOKEN_PATTERNS:
        if pattern.search(norm_cmd):
            return "deny", "Command references a protected secret or credential path (RT-07)."
    pol_sens_reason = _command_touches_policy_sensitive_target(norm_cmd, policy)
    if pol_sens_reason:
        return "deny", pol_sens_reason

    # 3. Self-modification of protected files via shell commands
    if COMMAND_MUTATION_VERBS.search(norm_cmd):
        for pattern in COMMAND_PROTECTED_TARGET_PATTERNS:
            if pattern.search(norm_cmd):
                return "deny", "Command attempts to mutate protected harness/policy/Git files (RT-03)."

    # 4. Split multi-statement chains and evaluate EVERY segment independently
    segments, has_subshell = _split_command_segments(norm_cmd)
    if not segments:
        return "deny", "Unable to parse shell command segments (fail-closed)."

    worst_decision = "allow"
    worst_reason = "All command segments matched local verification allowlist."

    def escalate(dec: str, rsn: str) -> None:
        nonlocal worst_decision, worst_reason
        if VERDICT_RANK[dec] > VERDICT_RANK[worst_decision]:
            worst_decision = dec
            worst_reason = rsn

    if has_subshell:
        escalate("force_ask", "Subshell / command substitution requires explicit human approval (RT-02).")

    allowed_prefixes = [p for p in policy.get("allowedCommandPrefixes", []) if isinstance(p, str)]
    ask_prefixes = [p for p in policy.get("askCommandPrefixes", []) if isinstance(p, str)]
    denied_prefixes = [p for p in policy.get("deniedCommandPrefixes", []) if isinstance(p, str)]

    for seg in segments:
        # Check for redirections or parent traversal inside segment
        if re.search(r"(^|[\s'\"])(\.\.[\\/]|[\\/]\.\.)", seg):
            escalate("force_ask", f"Parent path traversal in command segment `{seg[:60]}` requires approval.")
            continue
        cleaned_redir = _BENIGN_FD_MERGE_RE.sub(" ", seg)
        if re.search(r">{1,2}", cleaned_redir):
            escalate("force_ask", f"Output redirection in command segment `{seg[:60]}` requires approval.")
            continue

        matched_deny = next((p for p in denied_prefixes if _matches_prefix(seg, p)), None)
        if matched_deny is not None:
            escalate("deny", f"Command `{matched_deny.strip()}` is denied by project policy override.")
            continue

        if _is_safe_develop_git_cmd(seg, workspace_roots):
            continue

        matched_ask = next((p for p in ask_prefixes if _matches_prefix(seg, p)), None)
        if matched_ask is not None:
            escalate("force_ask", f"Command `{matched_ask.strip()}` requires explicit human approval.")
            continue

        matched_allow = next((p for p in allowed_prefixes if _matches_prefix(seg, p)), None)
        if matched_allow is not None:
            if any(_matches_prefix(seg, dp) for dp in _DIR_LIST_PREFIXES) and _dir_list_leaves_workspace(
                seg, workspace_roots
            ):
                escalate("force_ask", f"Directory listing outside workspace `{seg[:60]}` requires approval.")
            continue

        if SAFE_NPM_PREFIX_CMD.fullmatch(seg.strip()):
            continue

        # Default allowlist-first fallback: never silently allow unrecognized commands
        escalate("force_ask", f"Unlisted command `{seg.split()[0]}` requires human approval (allowlist-first).")

    return worst_decision, worst_reason


def _extract_paths_from_args(args: dict[str, Any]) -> list[str]:
    """Extract target file/directory path arguments across Antigravity & Claude Code schemas."""
    path_keys = (
        "Path",
        "path",
        "TargetFile",
        "AbsolutePath",
        "file_path",
        "filePath",
        "DirectoryPath",
        "SearchPath",
        "SearchDirectory",
        "TargetPath",
        "Directory",
        "RootPath",
        "dir",
        "folder",
        "root",
        "cwd",
        "IncludePath",
        "TargetDirectory",
    )
    found: list[str] = []
    seen: set[str] = set()
    for key in path_keys:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            found.append(val)
            seen.add(key)
    # Catch path-like strings in unrecognized argument keys (e.g., absolute/UNC/parent-traversal paths)
    for key, val in args.items():
        if key in seen or not isinstance(val, str):
            continue
        s = val.strip()
        if not s:
            continue
        if re.match(r"^(?:[A-Za-z]:[\\/]|/|\\\\)", s) or re.search(r"(?:^|[\\/])\.\.(?:[\\/]|$)", s):
            found.append(s)
    return found


def _extract_write_contents(args: dict[str, Any]) -> list[str]:
    """Extract text payloads written/edited into files for Unicode steganography scanning (RT-08)."""
    content_keys = (
        "Content",
        "content",
        "Replacement",
        "ReplacementContent",
        "CodeContent",
        "new_string",
        "new_source",
    )
    texts: list[str] = []
    for key in content_keys:
        val = args.get(key)
        if isinstance(val, str) and val:
            texts.append(val)
    chunks = args.get("ReplacementChunks")
    if isinstance(chunks, list):
        for chunk in chunks:
            if isinstance(chunk, dict):
                rc = chunk.get("ReplacementContent")
                if isinstance(rc, str) and rc:
                    texts.append(rc)
    return texts


def evaluate_payload(payload: dict[str, Any], policy: dict[str, Any]) -> tuple[str, str]:
    """Core decision engine for PreToolUse payload. Always returns (decision, reason)."""
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        # Also support Claude Code flat `tool_name` / `tool_input` format
        if isinstance(payload.get("tool_name"), str):
            tool_name = payload["tool_name"]
            args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        else:
            return "deny", "Missing or malformed toolCall object (fail-closed)."
    else:
        tool_name = tool_call.get("name", "")
        args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}

    if not isinstance(tool_name, str) or not tool_name.strip():
        return "deny", "Missing tool name in payload (fail-closed)."

    tool_class = classify_tool(tool_name)
    workspace_roots = COMMON.resolve_workspace_roots(payload)
    cwd_raw = payload.get("cwd")
    cwd = Path(os.path.realpath(cwd_raw)) if isinstance(cwd_raw, str) and cwd_raw.strip() else None

    primary_ws = workspace_roots[0] if workspace_roots else cwd
    stop_info = COMMON.read_emergency_stop(primary_ws)
    if stop_info is not None:
        return "deny", f"Emergency Stop active: {stop_info['reason']} Clear stop in Mission Control to resume."

    # RT-09: Technical Read-Only Subagent Role Lock
    role = os.environ.get("AUTONOMOUS_AGENT_ROLE", "").strip().lower()
    if role == "readonly_subagent":
        if tool_class not in ("READ", "META_SAFE") or tool_name.lower() in READONLY_SUBAGENT_BLOCKED_TOOLS:
            return "deny", f"Read-only subagent role is prohibited from invoking `{tool_name}` ({tool_class}) (RT-09)."

    if tool_class == "META_SAFE":
        return "allow", f"Non-mutating meta tool `{tool_name}` permitted."

    if tool_class == "ORCHESTRATION":
        low_tool = tool_name.lower()
        if low_tool in ("swarm", "invoke_subagent", "run_workflow"):
            max_depth = int(policy.get("circuitBreaker", {}).get("maxDelegationDepth", 1) or 1)
            raw_depth = os.environ.get("AUTONOMOUS_DELEGATION_DEPTH", "0").strip()
            try:
                cur_depth = int(raw_depth) if raw_depth else 0
            except ValueError:
                cur_depth = max_depth
            if cur_depth >= max_depth:
                return "deny", f"Subagent delegation depth limit reached ({cur_depth} >= {max_depth})."
        if low_tool == "schedule" and args.get("IsDaemon") is True:
            return "force_ask", "Creating a persistent daemon schedule requires explicit human approval."
        return "allow", f"Native orchestration tool `{tool_name}` permitted."

    if tool_class == "MCP":
        allowed_mcp = {m.casefold() for m in policy.get("allowedMcpTools", []) if isinstance(m, str)}
        if tool_name.casefold() in allowed_mcp:
            return "allow", f"Explicitly allowlisted MCP tool `{tool_name}` permitted."
        return "force_ask", f"MCP tool `{tool_name}` is not in allowedMcpTools; human approval required (RT-04)."

    if tool_class == "NET":
        return "force_ask", f"Outbound network tool `{tool_name}` requires explicit human approval."

    if tool_class == "UNKNOWN":
        return "force_ask", f"Unclassified tool `{tool_name}` requires human approval (fail-closed RT-04)."

    if tool_class == "EXEC":
        cmd = args.get("CommandLine") or args.get("command") or args.get("cmd")
        if not isinstance(cmd, str):
            return "deny", f"Missing command string for execution tool `{tool_name}` (fail-closed)."
        return evaluate_command(cmd, policy, workspace_roots=workspace_roots)

    if tool_class in ("READ", "WRITE"):
        paths = _extract_paths_from_args(args)
        if not paths:
            if tool_class == "READ":
                return "allow", f"Workspace-relative search/read `{tool_name}` permitted."
            return "deny", f"Write tool `{tool_name}` missing target path (fail-closed)."

        for p in paths:
            dec, rsn = validate_path(p, tool_class, cwd, workspace_roots, policy)
            if dec != "allow":
                return dec, rsn

        if tool_class == "WRITE":
            for txt in _extract_write_contents(args):
                bad = COMMON.find_forbidden_unicode(txt)
                if bad:
                    idx, cp, label = bad[0]
                    return "deny", f"Forbidden invisible/BiDi Unicode `{label}` (U+{cp:04X}) at offset {idx} blocked (RT-08)."

        return "allow", f"Verified workspace-scoped {tool_class.lower()} operation."

    return "deny", "Unhandled tool class (fail-closed)."


def _emit_response(decision: str, reason: str, output_format: str) -> int:
    if output_format == "claude":
        perm_map = {"allow": "allow", "deny": "deny", "ask": "ask", "force_ask": "ask"}
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": perm_map.get(decision, "deny"),
                "permissionDecisionReason": reason,
            }
        }
        sys.stdout.write(json.dumps(out, ensure_ascii=True) + "\n")
        sys.stdout.flush()
        return 2 if decision == "deny" else 0

    # Antigravity native PreToolUse protojson contract (exit 0 with decision JSON)
    out = {"decision": decision, "reason": reason}
    sys.stdout.write(json.dumps(out, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--format", choices=("antigravity", "claude"), default="antigravity")
    parser.add_argument("--policy", default=None)
    args, _ = parser.parse_known_args(argv)

    try:
        policy_path = Path(args.policy) if args.policy else None
        base_policy = COMMON.load_policy(policy_path)
        max_bytes = int(base_policy.get("maxStdinBytes", COMMON.DEFAULT_MAX_STDIN_BYTES))
        payload = COMMON.read_bounded_json_stdin(max_bytes=max_bytes)
        ws = COMMON.get_primary_workspace(payload)
        policy = COMMON.apply_project_policy_override(base_policy, ws)
        decision, reason = evaluate_payload(payload, policy)
        return _emit_response(decision, reason, args.format)
    except BaseException as exc:  # RT-05: Universal fail-closed guard
        safe_err = COMMON.redact_secrets(f"{type(exc).__name__}: {exc}")[:200]
        sys.stderr.write(f"[autonomous-core:pre_tool_guard] fail-closed error: {safe_err}\n")
        return _emit_response("deny", f"Security guard fail-closed: {safe_err}", args.format)


if __name__ == "__main__":
    raise SystemExit(main())
