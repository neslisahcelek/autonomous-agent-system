"""Zero-dependency human-gated skill promoter.

Validates a drafted skill directory (typically under `.agent-state/skill-drafts/<name>`)
with `skill_lint.py` and `unicode_audit.py --strict-configs --check-droppers`, then
promotes it into `<target>/.agents/skills/<name>/` (read natively by Antigravity,
Claude Code, and GitHub Copilot) and optionally mirrors to `.github/skills/<name>/`.

Usage:
    python -I -B -X utf8 scripts/promote_skill.py --draft <draft_dir> --target <project_dir> [--mirror-github-skills] [--force]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
COMMON_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "common.py"
SKILL_LINTER = REPO_ROOT / "plugins" / "autonomous-core" / "skills" / "security-review-gate" / "scripts" / "skill_lint.py"
UNICODE_AUDITOR = REPO_ROOT / "plugins" / "autonomous-core" / "skills" / "security-review-gate" / "scripts" / "unicode_audit.py"
VALID_SKILL_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")


def _load_common() -> Any:
    spec = importlib.util.spec_from_file_location("_autonomous_core_common_promote", str(COMMON_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load shared helper module: {COMMON_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


COMMON = _load_common()


def _run_validator(script: Path, args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, "-I", "-B", "-X", "utf8", str(script), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _copy_skill_tree_safe(src_dir: Path, dest_dir: Path, force: bool) -> list[str]:
    if dest_dir.exists():
        if COMMON.is_reparse_or_symlink_path(dest_dir):
            raise ValueError(f"Refusing to overwrite symlink/reparse destination: {dest_dir}")
        if not force:
            raise FileExistsError(f"Destination skill already exists (pass --force to overwrite): {dest_dir}")

    copied: list[str] = []
    files_to_copy: list[tuple[Path, Path]] = []
    for item in sorted(src_dir.rglob("*")):
        if COMMON.is_reparse_or_symlink_path(item):
            raise ValueError(f"Refusing to promote symlink/reparse entry inside draft: {item}")
        if item.is_file():
            rel = item.relative_to(src_dir)
            files_to_copy.append((item, dest_dir / rel))

    if dest_dir.exists() and force:
        shutil.rmtree(dest_dir)

    for src_file, dst_file in files_to_copy:
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_file, dst_file)
        copied.append(dst_file.relative_to(dest_dir.parent.parent.parent).as_posix())

    return copied


def promote_skill(
    draft_dir: Path,
    target_dir: Path,
    mirror_github_skills: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Validate and promote a drafted skill into a target repository."""
    if not draft_dir.is_dir() or COMMON.is_reparse_or_symlink_path(draft_dir):
        raise ValueError(f"Draft must be an existing non-symlink directory: {draft_dir}")

    resolved_draft = Path(os.path.realpath(str(draft_dir)))
    skill_name = resolved_draft.name
    if not VALID_SKILL_NAME.fullmatch(skill_name):
        raise ValueError(f"Invalid skill directory name `{skill_name}` (must match ^[a-z0-9-]+$).")
    if not (resolved_draft / "SKILL.md").is_file():
        raise ValueError(f"Draft directory is missing SKILL.md: {resolved_draft}")

    resolved_target = Path(os.path.realpath(str(target_dir)))
    if not resolved_target.is_dir() or COMMON.is_reparse_or_symlink_path(resolved_target):
        raise ValueError(f"Target must be an existing non-symlink directory: {target_dir}")

    lint_rc, lint_out, lint_err = _run_validator(SKILL_LINTER, [str(resolved_draft)])
    if lint_rc != 0:
        raise RuntimeError(f"skill_lint.py rejected draft:\n{lint_out or lint_err}")

    audit_rc, audit_out, audit_err = _run_validator(
        UNICODE_AUDITOR,
        [str(resolved_draft), "--strict-configs", "--check-droppers"],
    )
    if audit_rc != 0:
        raise RuntimeError(f"unicode_audit.py rejected draft:\n{audit_out or audit_err}")

    promoted_files: list[str] = []
    agents_dest = resolved_target / ".agents" / "skills" / skill_name
    promoted_files.extend(_copy_skill_tree_safe(resolved_draft, agents_dest, force=force))

    if mirror_github_skills:
        gh_dest = resolved_target / ".github" / "skills" / skill_name
        promoted_files.extend(_copy_skill_tree_safe(resolved_draft, gh_dest, force=force))

    return {
        "ok": True,
        "skill": skill_name,
        "lint": lint_out,
        "audit": audit_out,
        "promoted_files": promoted_files,
    }


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Validate and promote a drafted skill from staging into .agents/skills/ (and optionally .github/skills/)."
    )
    parser.add_argument("--draft", required=True, help="Path to drafted skill directory (e.g. .agent-state/skill-drafts/my-skill)")
    parser.add_argument("--target", required=True, help="Path to target project root directory")
    parser.add_argument(
        "--mirror-github-skills",
        action="store_true",
        help="Also copy the promoted skill to `.github/skills/<name>/` in addition to `.agents/skills/<name>/`",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite an existing promoted skill with the same name")
    args = parser.parse_args(argv)

    try:
        result = promote_skill(
            Path(args.draft),
            Path(args.target),
            mirror_github_skills=args.mirror_github_skills,
            force=args.force,
        )
    except Exception as exc:
        sys.stderr.write(f"Promote error: {exc}\n")
        return 1

    sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
