"""Zero-dependency single-command bootstrapper for wiring autonomous-core into a target project.

Usage:
    python -I -B -X utf8 scripts/bootstrap_project.py --target <project_dir> [--with-override] [--force]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
COMMON_PATH = REPO_ROOT / "plugins" / "autonomous-core" / "hooks" / "common.py"
BOOTSTRAP_TEMPLATES = REPO_ROOT / "templates" / "project-bootstrap"


def _load_common() -> Any:
    spec = importlib.util.spec_from_file_location("_autonomous_core_common_bootstrap", str(COMMON_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load shared helper module: {COMMON_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


COMMON = _load_common()


def bootstrap_project(
    target_dir: Path,
    with_override: bool = False,
    force: bool = False,
) -> dict[str, list[str]]:
    """Install `.agents/`, `AGENTS.md`, and `.agent-state/` templates into `target_dir` safely."""
    resolved_target = Path(os.path.realpath(str(target_dir)))
    if not resolved_target.is_dir() or COMMON.is_reparse_or_symlink_path(resolved_target):
        raise ValueError(f"Target must be an existing non-symlink directory: {target_dir}")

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
            _copy_safe(agent_file, resolved_target / ".agents" / "agents" / agent_file.name)

    agents_md_tpl = BOOTSTRAP_TEMPLATES / "AGENTS.template.md"
    if agents_md_tpl.is_file():
        _copy_safe(agents_md_tpl, resolved_target / "AGENTS.md")

    if with_override:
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

    return {"created": created, "skipped": skipped}


def main(argv: list[str] | None = None) -> int:
    COMMON.configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Bootstrap autonomous-core plugin wiring, swarm agents, and .agent-state templates into a project."
    )
    parser.add_argument("--target", required=True, help="Path to target project root directory")
    parser.add_argument(
        "--with-override",
        action="store_true",
        help="Also create `.agents/policy.override.json` from the example template",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing bootstrap files (default skips existing files)",
    )
    args = parser.parse_args(argv)

    try:
        result = bootstrap_project(
            Path(args.target),
            with_override=args.with_override,
            force=args.force,
        )
    except Exception as exc:
        sys.stderr.write(f"Bootstrap error: {exc}\n")
        return 2

    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "target": str(Path(args.target).resolve()),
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
