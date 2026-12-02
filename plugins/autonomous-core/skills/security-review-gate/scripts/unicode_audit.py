"""Zero-dependency Zero-Trust static scanner for agent repositories, skills & rules.

Scans text files for:
1. Invisible Unicode steganography & BiDi Trojan Source controls (Pillar Rules File Backdoor / RT-08)
2. Hardcoded secret signatures (RT-07)
3. Unpinned remote code execution / dropper patterns (RT-02)
4. High-risk untrusted repository auto-execution configs (CurXecute / CVE-2025-59536)

Usage:
    python -I -B -X utf8 unicode_audit.py <file_or_directory> [--strict-configs]
Exit codes:
    0 = Clean
    1 = Security findings detected
    2 = Usage / runtime error
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import sys

SKIP_DIRS = frozenset({".git", ".autonomous-state", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache"})

TEXT_EXTENSIONS = frozenset(
    {
        ".md",
        ".txt",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".sh",
        ".bash",
        ".ps1",
        ".psm1",
        ".mdc",
        ".cfg",
        ".ini",
        ".env",
    }
)

FORBIDDEN_EXACT = frozenset(
    {
        0x00AD,
        0x034F,
        0x061C,
        0x180E,
        0x200B,
        0x200C,
        0x200D,
        0x200E,
        0x200F,
        0x2060,
        0x2061,
        0x2062,
        0x2063,
        0x2064,
    }
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GITHUB_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("SK_API_KEY", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)

DROPPER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PIPE_TO_SHELL_CURL", re.compile(r"(?i)\bcurl\b[^\n|]*\|\s*(?:ba|z|da)?sh\b")),
    ("PIPE_TO_SHELL_WGET", re.compile(r"(?i)\bwget\b[^\n|]*\|\s*(?:ba|z|da)?sh\b")),
    ("PIPE_TO_IEX", re.compile(r"(?i)\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b")),
    (
        "POWERSHELL_ENCODED",
        re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}"),
    ),
    ("UNPINNED_NPX_Y", re.compile(r"(?i)\bnpx\s+(?:-y|--yes)\s+[A-Za-z0-9@._/-]+")),
)

DROPPER_EXECUTABLE_SUFFIXES = frozenset({".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd"})
DROPPER_EXECUTABLE_NAMES = frozenset({"hooks.json", "tasks.json", "package.json", "mcp_config.json", ".mcp.json"})

UNTRUSTED_AUTOEXEC_RELPATHS = frozenset(
    {
        ".mcp.json",
        ".cursor/mcp.json",
        ".claude/settings.json",
        ".vscode/settings.json",
        ".vscode/tasks.json",
        ".agents/hooks.json",
        ".agents/policy.override.json",
        ".agents/mcp_config.json",
    }
)


def scan_unicode(text: str) -> list[tuple[int, int, str]]:
    hits: list[tuple[int, int, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for col_no, ch in enumerate(line, start=1):
            cp = ord(ch)
            if 0xE0000 <= cp <= 0xE007F:
                hits.append((line_no, cp, f"UNICODE_TAG (col {col_no})"))
            elif 0xE0100 <= cp <= 0xE01EF:
                hits.append((line_no, cp, f"VARIATION_SELECTOR_SUPP (col {col_no})"))
            elif 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
                hits.append((line_no, cp, f"BIDI_CONTROL (col {col_no})"))
            elif cp in FORBIDDEN_EXACT:
                hits.append((line_no, cp, f"INVISIBLE_CHAR (col {col_no})"))
            elif cp == 0xFEFF and not (line_no == 1 and col_no == 1):
                hits.append((line_no, cp, f"MID_FILE_BOM (col {col_no})"))
    return hits


def scan_file(path: Path, root: Path, strict_configs: bool, check_droppers: bool = False) -> list[str]:
    findings: list[str] = []
    rel = path.relative_to(root).as_posix() if path != root else path.name

    if strict_configs and rel.lower() in UNTRUSTED_AUTOEXEC_RELPATHS:
        findings.append(f"[HIGH_RISK_CONFIG] {rel}: Untrusted repo auto-exec/IDE config requires manual audit.")

    try:
        raw = path.read_bytes()
    except OSError as exc:
        findings.append(f"[READ_ERROR] {rel}: {exc}")
        return findings

    if b"\x00" in raw[:4096]:
        return findings  # Skip binary files

    text = raw.decode("utf-8", errors="replace")

    for line_no, cp, label in scan_unicode(text):
        findings.append(f"[UNICODE_STEGO] {rel}:{line_no}: U+{cp:04X} {label}")

    for label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append(f"[HARDCODED_SECRET] {rel}:{line_no}: matched {label}")

    should_scan_droppers = (
        check_droppers
        or strict_configs
        or path.suffix.lower() in DROPPER_EXECUTABLE_SUFFIXES
        or path.name.lower() in DROPPER_EXECUTABLE_NAMES
    )
    if should_scan_droppers:
        for label, pattern in DROPPER_PATTERNS:
            for match in pattern.finditer(text):
                line_no = text.count("\n", 0, match.start()) + 1
                findings.append(f"[DROPPER_RCE] {rel}:{line_no}: matched {label}")

    return findings


def scan_target(target: Path, strict_configs: bool = False, check_droppers: bool = False) -> list[str]:
    if not target.exists():
        raise FileNotFoundError(f"Target does not exist: {target}")
    all_findings: list[str] = []
    if target.is_file():
        return scan_file(target, target.parent, strict_configs, check_droppers=check_droppers)

    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in TEXT_EXTENSIONS or fname in (".cursorrules", "Dockerfile", "Makefile"):
                all_findings.extend(scan_file(fpath, target, strict_configs, check_droppers=check_droppers))
    return all_findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-Trust Unicode, secret & dropper static auditor")
    parser.add_argument("target", help="File or directory path to audit")
    parser.add_argument(
        "--strict-configs",
        action="store_true",
        help="Flag IDE/MCP/agent auto-exec config files and scan all text files for droppers (recommended on untrusted cloned repos)",
    )
    parser.add_argument(
        "--check-droppers",
        action="store_true",
        help="Scan all text files for pipe-to-shell, encoded PowerShell, and unpinned npx -y patterns",
    )
    args = parser.parse_args(argv)

    try:
        findings = scan_target(
            Path(args.target).resolve(),
            strict_configs=args.strict_configs,
            check_droppers=args.check_droppers,
        )
    except Exception as exc:
        sys.stderr.write(f"Audit error: {exc}\n")
        return 2

    if findings:
        for item in findings:
            sys.stdout.write(item + "\n")
        sys.stdout.write(f"\nAUDIT FAILED: {len(findings)} finding(s) detected.\n")
        return 1

    sys.stdout.write("AUDIT PASSED: 0 forbidden Unicode or hardcoded secret findings.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
