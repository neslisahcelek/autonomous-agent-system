"""Repository integrity, schema conformance, zero-dependency & Unicode/secret self-audit tests."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_ROOT = REPO_ROOT / "plugins" / "autonomous-core"
UNICODE_SCANNER = PLUGIN_ROOT / "skills" / "security-review-gate" / "scripts" / "unicode_audit.py"


class TestRepoIntegrity(unittest.TestCase):
    def test_all_json_files_parse_cleanly(self) -> None:
        json_files = list(REPO_ROOT.rglob("*.json"))
        self.assertGreaterEqual(len(json_files), 5)
        for jf in json_files:
            with self.subTest(file=str(jf.relative_to(REPO_ROOT))):
                data = json.loads(jf.read_text(encoding="utf-8"))
                self.assertIsInstance(data, dict)

    def test_antigravity_plugin_and_hooks_conformance(self) -> None:
        manifest = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("name"), "autonomous-core")

        hooks = json.loads((PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8"))
        guard = hooks["autonomous-zero-trust-guard"]

        # RT-04: PreToolUse matcher MUST be catch-all `*`
        self.assertEqual(guard["PreToolUse"][0]["matcher"], "*")
        self.assertEqual(guard["PostToolUse"][0]["matcher"], "*")

        # RT-04: Every hook command MUST execute with `python -I -B -X utf8`
        all_cmds = []
        for event in ("PreToolUse", "PostToolUse"):
            for group in guard[event]:
                for h in group["hooks"]:
                    all_cmds.append(h["command"])
        for event in ("PreInvocation", "Stop"):
            for h in guard[event]:
                all_cmds.append(h["command"])

        self.assertEqual(len(all_cmds), 4)
        for cmd in all_cmds:
            self.assertTrue(
                cmd.startswith("python -I -B -X utf8 "),
                f"Hook command missing isolated flags: {cmd}",
            )

    def test_agents_md_respects_size_and_conciseness_limits(self) -> None:
        agents_md = PLUGIN_ROOT / "rules" / "AGENTS.md"
        raw = agents_md.read_bytes()
        lines = agents_md.read_text(encoding="utf-8").splitlines()
        self.assertLess(len(raw), 24000, "AGENTS.md exceeds Antigravity 24KB per-file limit")
        self.assertLessEqual(len(lines), 120, "AGENTS.md exceeds concise 120-line budget")

    def test_all_skills_have_valid_yaml_frontmatter(self) -> None:
        skills_dir = PLUGIN_ROOT / "skills"
        skill_dirs = sorted(p for p in skills_dir.iterdir() if p.is_dir())
        self.assertEqual(len(skill_dirs), 5)
        for sdir in skill_dirs:
            skill_md = sdir / "SKILL.md"
            self.assertTrue(skill_md.is_file(), f"Missing SKILL.md in {sdir.name}")
            text = skill_md.read_text(encoding="utf-8")
            m = re.match(r"^---\r?\n([\s\S]*?)\r?\n---", text)
            self.assertIsNotNone(m, f"Missing YAML frontmatter in {skill_md}")
            fm = m.group(1)
            name_m = re.search(r"^name:\s*([a-z0-9-]+)\s*$", fm, re.MULTILINE)
            self.assertIsNotNone(name_m, f"Missing valid lowercase hyphenated name in {skill_md}")
            self.assertEqual(name_m.group(1), sdir.name)
            self.assertRegex(fm, r"(?m)^description:\s*\S+")

    def test_plugin_python_scripts_use_zero_external_dependencies(self) -> None:
        mc_server = REPO_ROOT / "tools" / "mission-control" / "server.py"
        py_files = list((PLUGIN_ROOT / "hooks").glob("*.py")) + [UNICODE_SCANNER, mc_server]
        stdlib = sys.stdlib_module_names
        for pyf in py_files:
            with self.subTest(file=str(pyf.relative_to(REPO_ROOT))):
                tree = ast.parse(pyf.read_text(encoding="utf-8"), filename=str(pyf))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".", 1)[0]
                            self.assertIn(top, stdlib, f"Non-stdlib import `{top}` in {pyf.name}")
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".", 1)[0]
                        self.assertIn(top, stdlib, f"Non-stdlib import `{top}` in {pyf.name}")

    def test_mission_control_client_has_no_unsafe_dom_sinks(self) -> None:
        app_js = (REPO_ROOT / "tools" / "mission-control" / "static" / "app.js").read_text(encoding="utf-8")
        for forbidden in ("innerHTML", "outerHTML", "document.write", "eval(", "setHTMLUnsafe"):
            self.assertNotIn(forbidden, app_js, f"Unsafe DOM sink `{forbidden}` found in app.js")

    def test_sandbox_devcontainer_has_no_privileged_escape_flags(self) -> None:
        dc = json.loads((REPO_ROOT / "templates" / "sandbox" / "devcontainer.template.json").read_text(encoding="utf-8"))
        run_args = dc.get("runArgs", [])
        joined = " ".join(run_args) + " " + " ".join(dc.get("mounts", []))
        self.assertIn("--cap-drop=ALL", run_args)
        self.assertIn("--security-opt=no-new-privileges:true", run_args)
        self.assertNotIn("--privileged", joined)
        self.assertNotIn("docker.sock", joined)

    def test_unicode_and_secret_scanner_passes_across_entire_repository(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "utf8", str(UNICODE_SCANNER), str(REPO_ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"unicode_audit.py failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("AUDIT PASSED", proc.stdout)


if __name__ == "__main__":
    unittest.main()
