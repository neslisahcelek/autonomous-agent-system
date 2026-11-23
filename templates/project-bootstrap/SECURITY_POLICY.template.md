# Project Security Policy Declaration

Place a customized copy of this file in your target project root to declare project-specific autonomy boundaries.

## 1. Approved Local Verification Commands (Autonomous Allowlist)
- Unit tests: `<e.g., python -m unittest discover -s tests -v>`
- Linter / Typecheck: `<e.g., ruff check . / tsc --noEmit>`
- Local build (offline): `<e.g., npm run build>`

## 2. Explicit Human Approval Required (`force_ask`)
- Dependency installation or lockfile updates (`pip`, `npm`, `cargo`, `go get`)
- Any `git commit`, `git push`, branch deletion, or PR creation
- Any external network request or MCP tool call
- Database schema migrations (non-production only)

## 3. Strictly Prohibited (`deny`)
- Reading, printing, or committing `.env`, private keys, cloud creds, or `env`/`$env:` dumps
- Accessing files outside the repository root (including symlinks, NTFS junctions, UNC shares)
- Editing `.agents/`, `hooks.json`, `policy.json`, `.git/hooks/`, `.git/config`, or `.autonomous-state/`
- Production database/infrastructure credentials or bare-metal unattended ("YOLO") runs
- Unpinned remote installers (`npx -y`, `uvx`, `curl | sh`, `irm | iex`)
