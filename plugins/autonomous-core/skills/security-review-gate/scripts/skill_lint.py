"""Zero-dependency skill quality & Code-Mode linter for Agent Skills (SKILL.md).

Enforces deterministic quality and Zero-Trust hygiene rules:
1. Valid YAML frontmatter with directory-matching lowercase `name` and bounded `description`
2. Concise body length (<= 500 lines) to protect context budgets
3. Numbered execution steps with explicit verification checks
4. Concrete `## Error Recovery` failure-to-fix table (rejects bare "try again")
5. Bans embedded `.mcp.json` / `mcp_config.json` auto-exec configs inside skill directories
6. Rejects invisible/BiDi Unicode steganography characters

Usage:
    python -I -B -X utf8 skill_lint.py <skills_dir_or_skill_dir>
Exit codes:
    0 = All skills passed
    1 = One or more lint failures
    2 = Usage / runtime error
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

MAX_SKILL_LINES = 500
MAX_DESCRIPTION_CHARS = 1200

FORBIDDEN_EXACT = frozenset(
    {0x00AD, 0x034F, 0x061C, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064}
)
BANNED_SKILL_FILES = frozenset({".mcp.json", "mcp_config.json"})
VAGUE_RETRY_ONLY = re.compile(r"^(?:just\s+)?(?:try\s+again|retry(?:\s+again)?|re-run)\.?$", re.IGNORECASE)
VERIFICATION_HINT = re.compile(r"(?i)\b(?:verif\w*|exit_code|exit\s+code|check|confirm|assert|test|lint|validate)\b")


def _extract_frontmatter(text: str) -> tuple[str | None, str]:
    m = re.match(r"^---\r?\n([\s\S]*?)\r?\n---\r?\n?", text)
    if not m:
        return None, text
    return m.group(1), text[m.end() :]


def _extract_description(frontmatter: str) -> str:
    lines = frontmatter.splitlines()
    for idx, line in enumerate(lines):
        m = re.match(r"^description:\s*(.*)$", line)
        if not m:
            continue
        first = m.group(1).strip()
        if first in (">-", ">", "|-", "|"):
            parts: list[str] = []
            for cont in lines[idx + 1 :]:
                if cont.startswith((" ", "\t")) or not cont.strip():
                    parts.append(cont.strip())
                else:
                    break
            return " ".join(p for p in parts if p)
        return first.strip("'\"")
    return ""


def _has_forbidden_unicode(text: str) -> str | None:
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F or 0xE0100 <= cp <= 0xE01EF or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            return f"U+{cp:04X} at offset {idx}"
        if cp in FORBIDDEN_EXACT or (cp == 0xFEFF and idx > 0):
            return f"U+{cp:04X} at offset {idx}"
    return None


def _check_error_recovery_section(body: str) -> list[str]:
    errors: list[str] = []
    sec_m = re.search(r"(?im)^##\s+Error\s+Recovery\b.*$", body)
    if not sec_m:
        return ["missing mandatory `## Error Recovery` section with concrete failure-to-fix table."]
    tail = body[sec_m.end() :]
    next_h2 = re.search(r"(?m)^##\s+", tail)
    section_text = tail[: next_h2.start()] if next_h2 else tail

    data_rows: list[list[str]] = []
    for raw_line in section_text.splitlines():
        line = raw_line.strip()
        if not (line.startswith("|") and line.endswith("|")):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 2:
            continue
        if all(re.fullmatch(r":?-+:?", c) for c in cells):
            continue
        if cells[0].lower() in ("failure", "symptom", "error", "failure / symptom", "issue"):
            continue
        data_rows.append(cells)

    if not data_rows:
        errors.append("`## Error Recovery` must include a Markdown table mapping failures to concrete recovery actions.")
        return errors

    for row in data_rows:
        action = row[1].strip("` ")
        if not action or VAGUE_RETRY_ONLY.fullmatch(action):
            errors.append(f"`## Error Recovery` row `{row[0]}` has non-actionable fix `{row[1]}` (no bare 'try again').")
    return errors


def lint_skill_dir(skill_dir: Path) -> list[str]:
    findings: list[str] = []
    prefix = f"[{skill_dir.name}]"

    for p in skill_dir.rglob("*"):
        if p.is_file() and p.name.lower() in BANNED_SKILL_FILES:
            findings.append(f"{prefix} banned auto-exec file `{p.relative_to(skill_dir).as_posix()}` (use Code Mode scripts instead).")

    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        findings.append(f"{prefix} missing SKILL.md.")
        return findings

    text = skill_md.read_text(encoding="utf-8", errors="replace")
    bad_uni = _has_forbidden_unicode(text)
    if bad_uni:
        findings.append(f"{prefix} forbidden invisible/BiDi Unicode ({bad_uni}).")

    lines = text.splitlines()
    if len(lines) > MAX_SKILL_LINES:
        findings.append(f"{prefix} SKILL.md has {len(lines)} lines (limit {MAX_SKILL_LINES}).")

    fm, body = _extract_frontmatter(text)
    if fm is None:
        findings.append(f"{prefix} missing YAML frontmatter (`---`).")
        return findings

    name_m = re.search(r"^name:\s*([a-z0-9-]+)\s*$", fm, re.MULTILINE)
    if not name_m:
        findings.append(f"{prefix} missing valid lowercase hyphenated `name` in frontmatter.")
    elif name_m.group(1) != skill_dir.name:
        findings.append(f"{prefix} frontmatter `name` ({name_m.group(1)}) != directory name ({skill_dir.name}).")

    desc = _extract_description(fm)
    if not desc:
        findings.append(f"{prefix} missing non-empty `description` in frontmatter.")
    elif len(desc) > MAX_DESCRIPTION_CHARS:
        findings.append(f"{prefix} frontmatter `description` is {len(desc)} chars (limit {MAX_DESCRIPTION_CHARS}).")

    if not re.search(r"(?m)^\s*1\.\s+\S+", body):
        findings.append(f"{prefix} body must include numbered procedure steps (`1. ...`).")

    if not VERIFICATION_HINT.search(body):
        findings.append(f"{prefix} body must reference concrete verification/checking before completion.")

    for err in _check_error_recovery_section(body):
        findings.append(f"{prefix} {err}")

    return findings


def discover_skill_dirs(target: Path) -> list[Path]:
    if not target.exists():
        raise FileNotFoundError(f"Target does not exist: {target}")
    if (target / "SKILL.md").is_file():
        return [target]
    if target.is_dir():
        dirs = sorted(p for p in target.iterdir() if p.is_dir() and not p.name.startswith("."))
        if dirs:
            return dirs
    raise ValueError(f"No skill directories found under: {target}")


def lint_target(target: Path) -> tuple[int, list[str]]:
    skill_dirs = discover_skill_dirs(target)
    all_findings: list[str] = []
    for sdir in skill_dirs:
        all_findings.extend(lint_skill_dir(sdir))
    return len(skill_dirs), all_findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lint Agent Skills for structure, budget, and error recovery")
    parser.add_argument("target", help="Path to a single skill directory or a skills root directory")
    args = parser.parse_args(argv)

    try:
        count, findings = lint_target(Path(args.target).resolve())
    except Exception as exc:
        sys.stderr.write(f"Skill lint error: {exc}\n")
        return 2

    if findings:
        for item in findings:
            sys.stdout.write(item + "\n")
        sys.stdout.write(f"\nSKILL LINT FAILED: {len(findings)} issue(s) across {count} skill(s).\n")
        return 1

    sys.stdout.write(f"SKILL LINT PASSED: {count} skill(s) clean.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
