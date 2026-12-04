"""Zero-dependency single-command bootstrapper for wiring autonomous-core into a target project.

Generates Antigravity (`.agents/`) and GitHub Copilot (`.github/`) artifacts automatically
so every bootstrapped project works seamlessly in both Antigravity and GitHub Copilot / CLI.

Usage:
    python -I -B -X utf8 scripts/bootstrap_project.py --target <project_dir> [--stack android --stack compose] [--with-override] [--no-copilot] [--force]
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
BOOTSTRAP_TEMPLATES = REPO_ROOT / "templates" / "project-bootstrap"
CORE_SKILLS_DIR = REPO_ROOT / "plugins" / "autonomous-core" / "skills"
SKILL_PACKS_DIR = REPO_ROOT / "skill-packs"
SKIP_COPY_DIRS = frozenset({"__pycache__", ".pytest_cache"})


def _load_common() -> Any:
    spec = importlib.util.spec_from_file_location("_autonomous_core_common_bootstrap", str(COMMON_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load shared helper module: {COMMON_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


COMMON = _load_common()


def list_available_stacks() -> list[str]:
    if not SKILL_PACKS_DIR.is_dir():
        return []
    return sorted(
        p.name
        for p in SKILL_PACKS_DIR.iterdir()
        if p.is_dir() and (p / "SKILL.md").is_file()
    )


def _convert_agent_to_copilot_md(
    agent_text: str,
    copilot_pro_model: str = "",
    copilot_flash_model: str = "",
) -> str:
    """Convert an Antigravity agent markdown file into a clean GitHub Copilot `.agent.md` file."""
    m = re.match(r"^---\r?\n([\s\S]*?)\r?\n---\r?\n?", agent_text)
    if not m:
        return agent_text
    fm = m.group(1)
    body = agent_text[m.end() :]

    name_m = re.search(r"^name:\s*(.+)$", fm, re.MULTILINE)
    agent_name = name_m.group(1).strip().strip("'\"") if name_m else "agent"

    model_m = re.search(r"^model:\s*(.+)$", fm, re.MULTILINE)
    tier = model_m.group(1).strip().strip("'\"").lower() if model_m else ""
    mapped_model = ""
    if tier == "pro" and copilot_pro_model.strip():
        mapped_model = copilot_pro_model.strip()
    elif tier in ("flash", "flash_lite") and copilot_flash_model.strip():
        mapped_model = copilot_flash_model.strip()

    desc_lines: list[str] = []
    fm_lines = fm.splitlines()
    for idx, line in enumerate(fm_lines):
        dm = re.match(r"^description:\s*(.*)$", line)
        if not dm:
            continue
        first = dm.group(1).strip()
        if first in (">-", ">", "|-", "|"):
            for cont in fm_lines[idx + 1 :]:
                if cont.startswith((" ", "\t")) or not cont.strip():
                    desc_lines.append(cont.strip())
                else:
                    break
        else:
            desc_lines.append(first.strip("'\""))
        break
    description = " ".join(p for p in desc_lines if p) or f"Autonomous {agent_name} role."

    model_line = f"model: {mapped_model}\n" if mapped_model else ""
    header = (
        "---\n"
        f"name: {agent_name}\n"
        f"description: {json.dumps(description, ensure_ascii=True)}\n"
        f"{model_line}"
        "---\n\n"
    )
    return header + body.lstrip("\r\n")


def _build_copilot_instructions(stacks: list[str], stacks_dir: str) -> str:
    stack_note = (
        f"- Active tech-stack skills in `{stacks_dir}`: {', '.join(f'`{s}`' for s in stacks)}\n"
        if stacks
        else ""
    )
    return (
        "# GitHub Copilot Repository Instructions\n\n"
        "Follow `AGENTS.md` at the repository root as the authoritative engineering and Zero-Trust constitution.\n\n"
        "## Workflow & Safety Rules\n"
        "- Track active milestones and tasks in `.agent-state/task_state.json` and handoff notes in `.agent-state/PROGRESS.md`.\n"
        "- Use the custom agents in `.github/agents/` (`planner`, `implementer`, `verifier`, `skill-curator`) for role separation.\n"
        f"- Core workflow skills live in `.github/skills/`; tech-stack skills live in `{stacks_dir}`.\n"
        f"{stack_note}"
        "- Never claim completion without deterministic verification (`exit_code == 0` on tests/linters).\n"
        "- Never write directly to `.agents/skills/` or `.github/skills/`; draft new skills under `.agent-state/skill-drafts/<name>/` for human review and promotion.\n"
    )


DEFAULT_GITIGNORE = (
    "# Autonomous runtime & local secrets\n"
    ".autonomous-state/\n"
    ".env\n"
    ".env.*\n"
    "!.env.example\n"
    "local.properties\n"
    "*.keystore\n"
    "*.jks\n"
    "__pycache__/\n"
    ".venv/\n"
    "node_modules/\n"
)


def _init_git_repo_on_develop(project_dir: Path, remote_url: str = "") -> dict[str, Any]:
    """Initialize a fresh Git repo with `main` -> `develop` branch and optional remote."""
    info: dict[str, Any] = {"gitInitialized": False, "branch": "", "remote": ""}
    if (project_dir / ".git").exists():
        return info

    def _run_git(args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=str(project_dir),
            capture_output=True,
            text=True,
            check=False,
        )

    init_proc = _run_git(["init", "-b", "main"])
    if init_proc.returncode != 0:
        raise RuntimeError(f"git init failed: {init_proc.stderr.strip() or init_proc.stdout.strip()}")

    gitignore = project_dir / ".gitignore"
    if not gitignore.exists():
        gitignore.write_text(DEFAULT_GITIGNORE, encoding="utf-8", newline="\n")

    _run_git(["add", ".gitignore"])
    commit_proc = _run_git(
        [
            "-c",
            "user.name=Autonomous Bootstrap",
            "-c",
            "user.email=bootstrap@local",
            "commit",
            "-m",
            "chore: initial repository scaffold",
        ]
    )
    if commit_proc.returncode != 0:
        _run_git(["commit", "--allow-empty", "-m", "chore: initial repository scaffold"])

    br_proc = _run_git(["checkout", "-b", "develop"])
    if br_proc.returncode != 0:
        raise RuntimeError(f"git checkout -b develop failed: {br_proc.stderr.strip()}")

    info["gitInitialized"] = True
    info["branch"] = "develop"

    if remote_url.strip():
        rem_proc = _run_git(["remote", "add", "origin", remote_url.strip()])
        if rem_proc.returncode == 0:
            info["remote"] = remote_url.strip()

    return info


def bootstrap_project(
    target_dir: Path,
    with_override: bool = False,
    force: bool = False,
    stacks: list[str] | None = None,
    runtime: str = "both",
    with_copilot: bool | None = None,
    init_project: bool = False,
    remote_url: str = "",
    copilot_pro_model: str = "",
    copilot_flash_model: str = "",
) -> dict[str, Any]:
    """Install Antigravity (`.agents/`), GitHub Copilot (`.github/`), or both, plus `AGENTS.md` and `.agent-state/`."""
    if with_copilot is False:
        runtime = "antigravity"
    if runtime not in ("both", "antigravity", "copilot"):
        raise ValueError(f"Unsupported runtime `{runtime}`. Use one of: both, antigravity, copilot.")

    enable_antigravity = runtime in ("both", "antigravity")
    enable_copilot = runtime in ("both", "copilot")

    if init_project and not target_dir.exists():
        if COMMON.is_reparse_or_symlink_path(target_dir.parent):
            raise ValueError(f"Refusing to initialize inside symlink/reparse parent: {target_dir.parent}")
        target_dir.mkdir(parents=True, exist_ok=True)

    resolved_target = Path(os.path.realpath(str(target_dir)))
    if not resolved_target.is_dir() or COMMON.is_reparse_or_symlink_path(resolved_target):
        raise ValueError(f"Target must be an existing non-symlink directory (or pass --init): {target_dir}")

    git_info = _init_git_repo_on_develop(resolved_target, remote_url=remote_url) if init_project else {
        "gitInitialized": False,
        "branch": "",
        "remote": "",
    }

    available_stacks = list_available_stacks()
    selected_stacks: list[str] = []
    for raw_stack in stacks or []:
        stack = raw_stack.strip().lower()
        if not stack:
            continue
        if stack not in available_stacks:
            raise ValueError(
                f"Unknown skill stack `{stack}`. Available stacks: {', '.join(available_stacks) or '(none)'}"
            )
        if stack not in selected_stacks:
            selected_stacks.append(stack)

    created: list[str] = []
    skipped: list[str] = []

    def _write_text_safe(dest: Path, text: str) -> None:
        rel = dest.relative_to(resolved_target).as_posix()
        if dest.exists() and not force:
            skipped.append(rel)
            return
        if dest.exists() and COMMON.is_reparse_or_symlink_path(dest):
            raise ValueError(f"Refusing to overwrite symlink/reparse target: {rel}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8", newline="\n")
        created.append(rel)

    def _copy_safe(src: Path, dest: Path) -> None:
        rel = dest.relative_to(resolved_target).as_posix()
        if dest.exists() and not force:
            skipped.append(rel)
            return
        if dest.exists() and COMMON.is_reparse_or_symlink_path(dest):
            raise ValueError(f"Refusing to overwrite symlink/reparse target: {rel}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        created.append(rel)

    def _copy_tree_safe(src_root: Path, dst_root: Path) -> None:
        for item in sorted(src_root.rglob("*")):
            if any(part in SKIP_COPY_DIRS for part in item.parts):
                continue
            if COMMON.is_reparse_or_symlink_path(item):
                raise ValueError(f"Refusing to copy symlink/reparse source: {item}")
            if item.is_file():
                _copy_safe(item, dst_root / item.relative_to(src_root))

    if enable_antigravity:
        plugins_cfg = {
            "entries": [
                {
                    "path": (REPO_ROOT / "plugins").as_posix(),
                    "include_only": ["autonomous-core"],
                }
            ]
        }
        _write_text_safe(
            resolved_target / ".agents" / "plugins.json",
            json.dumps(plugins_cfg, indent=2, ensure_ascii=True) + "\n",
        )

    agents_src = BOOTSTRAP_TEMPLATES / ".agents" / "agents"
    if agents_src.is_dir():
        for agent_file in sorted(agents_src.glob("*.md")):
            if enable_antigravity:
                _copy_safe(agent_file, resolved_target / ".agents" / "agents" / agent_file.name)
            if enable_copilot:
                copilot_md = _convert_agent_to_copilot_md(
                    agent_file.read_text(encoding="utf-8"),
                    copilot_pro_model=copilot_pro_model,
                    copilot_flash_model=copilot_flash_model,
                )
                _write_text_safe(
                    resolved_target / ".github" / "agents" / f"{agent_file.stem}.agent.md",
                    copilot_md,
                )

    agents_md_tpl = BOOTSTRAP_TEMPLATES / "AGENTS.template.md"
    if agents_md_tpl.is_file():
        _copy_safe(agents_md_tpl, resolved_target / "AGENTS.md")

    stacks_root = resolved_target / ".agents" / "skills" if enable_antigravity else resolved_target / ".github" / "skills"
    stacks_rel = ".agents/skills/" if enable_antigravity else ".github/skills/"

    if enable_copilot:
        _write_text_safe(
            resolved_target / ".github" / "copilot-instructions.md",
            _build_copilot_instructions(selected_stacks, stacks_rel),
        )
        if CORE_SKILLS_DIR.is_dir():
            for core_skill in sorted(p for p in CORE_SKILLS_DIR.iterdir() if p.is_dir() and (p / "SKILL.md").is_file()):
                _copy_tree_safe(core_skill, resolved_target / ".github" / "skills" / core_skill.name)

    for stack in selected_stacks:
        pack_dir = SKILL_PACKS_DIR / stack
        _copy_tree_safe(pack_dir, stacks_root / stack)

    if with_override and enable_antigravity:
        ov_src = BOOTSTRAP_TEMPLATES / ".agents" / "policy.override.example.json"
        if ov_src.is_file():
            _copy_safe(ov_src, resolved_target / ".agents" / "policy.override.json")

    state_mappings = (
        ("task_state.template.json", "task_state.json"),
        ("PROGRESS.template.md", "PROGRESS.md"),
        ("HANDOFF.template.md", "HANDOFF.md"),
        ("DECISIONS.template.md", "DECISIONS.md"),
        ("papercuts.template.jsonl", "papercuts.jsonl"),
    )
    for src_name, dst_name in state_mappings:
        src_path = BOOTSTRAP_TEMPLATES / ".agent-state" / src_name
        if src_path.is_file():
            _copy_safe(src_path, resolved_target / ".agent-state" / dst_name)

    return {
        "created": created,
        "skipped": skipped,
        "stacks": selected_stacks,
        "runtime": runtime,
        "git": git_info,
    }


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Bootstrap autonomous-core for Antigravity, GitHub Copilot, or both, with optional --init and --stack."
    )
    parser.add_argument("--target", help="Path to target project root directory")
    parser.add_argument(
        "--init",
        action="store_true",
        help="Create target directory if missing, initialize Git (`main` -> `develop`), and create default `.gitignore`",
    )
    parser.add_argument(
        "--remote",
        default="",
        help="Optional Git `origin` remote URL to attach when `--init` initializes a new repository",
    )
    parser.add_argument(
        "--runtime",
        choices=("both", "antigravity", "copilot"),
        default="both",
        help="Target agent runtime layout: `antigravity` (.agents/), `copilot` (.github/), or `both` (default)",
    )
    parser.add_argument(
        "--stack",
        action="append",
        default=[],
        help="Optional tech-stack skill pack to install (repeatable, e.g. --stack android --stack compose)",
    )
    parser.add_argument(
        "--list-stacks",
        action="store_true",
        help="List available optional tech-stack skill packs and exit",
    )
    parser.add_argument(
        "--with-override",
        action="store_true",
        help="Also create `.agents/policy.override.json` from the example template (Antigravity / both)",
    )
    parser.add_argument(
        "--no-copilot",
        action="store_true",
        help="Shorthand for `--runtime antigravity` (skip generating `.github/` Copilot files)",
    )
    parser.add_argument(
        "--copilot-pro-model",
        default="",
        help="Optional Copilot model name for `pro` roles (planner, verifier) in `.github/agents/*.agent.md`",
    )
    parser.add_argument(
        "--copilot-flash-model",
        default="",
        help="Optional Copilot model name for `flash` roles (implementer, skill-curator) in `.github/agents/*.agent.md`",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing bootstrap files (default skips existing files)",
    )
    args = parser.parse_args(argv)

    if args.list_stacks:
        sys.stdout.write(json.dumps({"stacks": list_available_stacks()}, indent=2, ensure_ascii=True) + "\n")
        return 0

    if not args.target:
        parser.error("--target is required unless --list-stacks is specified.")

    runtime = "antigravity" if args.no_copilot else args.runtime

    try:
        result = bootstrap_project(
            Path(args.target),
            with_override=args.with_override,
            force=args.force,
            stacks=args.stack,
            runtime=runtime,
            init_project=args.init,
            remote_url=args.remote,
            copilot_pro_model=args.copilot_pro_model,
            copilot_flash_model=args.copilot_flash_model,
        )
    except Exception as exc:
        sys.stderr.write(f"Bootstrap error: {exc}\n")
        return 2

    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "target": str(Path(args.target).resolve()),
                "runtime": result["runtime"],
                "copilot_enabled": result["runtime"] in ("both", "copilot"),
                "stacks": result["stacks"],
                "git": result["git"],
                "created": result["created"],
                "skipped": result["skipped"],
            },
            indent=2,
            ensure_ascii=True,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
