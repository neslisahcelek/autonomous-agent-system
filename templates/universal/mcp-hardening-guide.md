# Hardened MCP Configuration & Governance Guide

> **Default Posture:** `autonomous-core` bundles **ZERO active third-party MCP servers** by design. Add an MCP server ONLY when native local tools cannot solve the task safely, and enforce every control below.

---

## 1. Mandatory Pre-Adoption Security Gate

Before enabling ANY MCP server:
1. **Verify Provenance & CVE History:** Confirm official maintainer, active patches, and zero unpatched RCE/bypass advisories (see [docs/security-audit-ledger.md](../../docs/security-audit-ledger.md)).
2. **Ban Unpinned Remote Launchers:** NEVER configure `npx -y <pkg>` or unpinned `uvx`. Install into a dedicated lockfile/venv or container pinned to an exact version **and** cryptographic SHA-256 / container image digest.
3. **Inspect Tool Descriptions (Anti-Tool-Poisoning & Rug-Pull):** Capture a SHA-256 hash of every exposed tool's `name`, `description`, and JSON schema on initial audit; scan all descriptions for hidden Unicode (`unicode_audit.py`) and covert instructions.
4. **Break the Lethal Trifecta:** Never connect an MCP server that reads untrusted external inputs (public GitHub issues, web pages, support tickets) inside the same session that holds private secrets or unrestricted write/egress tools.
5. **Enforce Read-Only at Engine/OS Level:** Never rely on client-side SQL parsers (`CVE-2026-85620`, `CVE-2026-130008`). Use least-privilege DB roles (`default_transaction_read_only=on`), single-repo read-only fine-grained GitHub PATs, and OS read-only mounts.
6. **Prevent Context Bloat:** Keep active MCP tools minimal and prefer lazy/on-demand tool loading so tool schemas do not consume >20% of the context window.

---

## 2. Hardened Reference Skeleton (`mcp_config.json` — Disabled Example Only)

Do NOT copy blindly—substitute pinned local paths, container digests, and scoped read-only credentials:

```json
{
  "mcpServers": {
    "example-local-stdio-pinned": {
      "command": "/absolute/path/to/pinned/venv/bin/python",
      "args": [
        "-I",
        "/absolute/path/to/audited/server.py",
        "--root",
        "/absolute/path/to/single-workspace",
        "--read-only"
      ],
      "env": {
        "PYTHONUTF8": "1"
      }
    },
    "example-remote-streamable-http": {
      "url": "https://mcp.internal.example.com/mcp"
    }
  }
}
```

### Explicitly Prohibited MCP Patterns
- Binding unauthenticated local MCP HTTP/SSE servers or inspectors to `0.0.0.0` (`CVE-2025-49596`).
- Using legacy unauthenticated `mcp-remote` bridges against untrusted endpoints (`CVE-2025-6514`).
- Enabling `browser_run_code` in Playwright MCP or running browsers with personal logged-in cookies/profiles.
- Passing broad personal classic PATs, `service_role` DB keys, or cloud admin IAM credentials via `env`.

---

## 3. Approved Opt-In Tooling Profiles (Zero-Spend & Leak-Safe)

### A. `chrome-devtools-mcp` (UI / DOM / Performance Verification)
- Keep `allowedMcpTools` empty by default; if a project explicitly enables Chrome DevTools MCP tools, allowlist only the read/audit tools needed (avoid unguarded persistent personal browser profiles).
- **Mandatory Session Hygiene:** Always run against an isolated/disposable browser context and close pages/contexts cleanly at the end of each verification run to prevent multi-GB RAM leaks across overnight loops.

### B. `gemini-api` CLI (Optional Media & Deep Research — Human-Approved Only)
- `gemini-api ` is kept under `askCommandPrefixes` in `policy.json`: **every invocation triggers `force_ask` human approval**, preventing accidental paid API spend.
- Always preview payloads with `--dry-run` first, store keys in the OS keychain (`gemini-api configure`) rather than `.env*` files, and capture returned file paths / interaction IDs instead of dumping raw blobs into context.
