---
name: security-review-gate
description: >-
  Run a Zero-Trust security review before adopting any external tool, skill,
  MCP server, dependency, or sensitive code diff. Includes an automated
  zero-dependency Python scanner for invisible Unicode steganography, secret
  leaks, and unsafe remote execution patterns.
---

# Security Review Gate (Zero-Trust Pre-Flight)

Security is Priority #1. Run this gate before incorporating external skills, rules files, MCP servers, packages, or high-risk code changes.

## Automated Repository & File Scanner

Run the bundled zero-dependency Python 3.11 scanner against any target file or cloned repository BEFORE trusting or executing it:

```powershell
python -I -B -X utf8 plugins/autonomous-core/skills/security-review-gate/scripts/unicode_audit.py <target_path>
```

The scanner checks for:
1. **Invisible Unicode / Rules File Backdoor (RT-08):** Unicode Tags (`U+E0000-U+E007F`), Variation Selectors Supplement (`U+E0100-U+E01EF`), BiDi overrides/isolates (`U+202A-U+202E`, `U+2066-U+2069`), and zero-width characters (`U+200B-U+200F`, `U+2060-U+2064`, mid-file `U+FEFF`).
2. **Unsafe Supply-Chain / Dropper Patterns:** `curl | sh`, `wget | bash`, `irm | iex`, `npx -y`, `powershell -ec`/`-EncodedCommand`.
3. **High-Risk Repo Auto-Exec Configs:** Presence of `.mcp.json`, `.cursor/mcp.json`, `.vscode/settings.json` (`autoApprove`), `.claude/settings.json`, or repo-local `.agents/hooks.json` in untrusted repositories.
4. **Hardcoded Secret Signatures:** AWS keys, GitHub PATs, `sk-*` tokens, Google API keys, Slack tokens, JWTs, PEM private key blocks.

## 6-Pillar Manual Audit Checklist (External Tools / Skills / MCPs)

Before approving ANY third-party component, verify every pillar:
1. **Provenance & License:** Known maintainer, active maintenance, clear OSS license, no recent hijack/CVE advisories.
2. **No Unpinned Remote Execution:** Exact version + cryptographic hash/commit SHA pinning (verify `git rev-parse HEAD == pinned_sha` to defeat Plugin4Shell). Zero `npx -y`, `uvx`, or `curl | sh`.
3. **Least Privilege:** No broad personal PATs, no DB `service_role` keys, no host credential directory mounts (`~/.ssh`, `~/.aws`, `~/.kube`), and read-only enforced at engine/OS level (not SQL regex).
4. **Break the Lethal Trifecta:** Never combine (a) private data/secrets, (b) untrusted external input, and (c) unrestricted outbound network/write tools in one agent context.
5. **Bounded Loops & Cost Caps:** Hard iteration cap, error-hash circuit breaker, wall-clock TTL, and safe `Stop` semantics.
6. **Fail-Closed & Portable:** Rejects unknown inputs safely; handles Windows NTFS junctions, ADS, case-insensitivity, and UTF-8 cleanly.

## Rejection Policy

If ANY critical finding fails, **DO NOT INCLUDE** the component. Record the rejection and risk rationale in the project's security audit log / `.agent-state/DECISIONS.md`.

## Post-Install Smoke Test (Mandatory After Approved Package Installs)

Right after installing any approved Python or Node dependency:
1. Run an explicit runtime import / CLI smoke check (catches missing transitive dependencies such as `requests` in `faster-whisper` alongside newer `huggingface-hub`).
2. Check npm `allow-scripts` / postinstall warnings (e.g., `esbuild`) and run `npm run typecheck` or `unittest` immediately to verify the pinned environment before building features.
