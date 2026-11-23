# Claude Code Adapter (`CLAUDE.md` & `.claude/settings.json`)

Use this adapter when running Claude Code against a project protected by `autonomous-core`.

## 1. `CLAUDE.md` Inclusion

Place this minimal pointer in your repository's `CLAUDE.md`:

```markdown
# Claude Code Project Instructions

Follow all rules in `AGENTS.md`.
- Keep changes atomic, verifiable, and strictly within workspace boundaries.
- Never self-modify `.claude/`, `.agents/`, `.git/hooks/`, or security hooks.
- Never claim completion without fresh verification command output (`exit_code == 0`).
```

## 2. Deterministic Hook Wiring (`.claude/settings.json`)

Point Claude Code hooks directly to the isolated `autonomous-core` Python 3.11 scripts using `--format claude` (emits Claude Code `hookSpecificOutput` JSON and returns exit code `2` on `deny`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "python -I -B -X utf8 C:/Users/Nesli/Documents/GitHub/autonomous-agent-system/plugins/autonomous-core/hooks/pre_tool_guard.py --format claude",
            "timeout": 10
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "python -I -B -X utf8 C:/Users/Nesli/Documents/GitHub/autonomous-agent-system/plugins/autonomous-core/hooks/post_tool_audit.py",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

> **Security Warning (CVE-2025-59536 / CVE-2026-21852):** Always inspect `.claude/settings.json` and `.mcp.json` manually before opening any untrusted third-party repository. Never run `--dangerously-skip-permissions` on a bare-metal host.
