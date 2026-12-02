# AGENTS.md

<!-- Keep this file static at the top of prompts for implicit prompt caching (4,096+ tokens); store changing state in .agent-state/. -->

## Project
<One concise paragraph: what this repository does, tech stack, and entry points.>

## Commands (safe read/verification commands; add project-specific entries in `.agents/policy.override.json`)
- test: `<e.g., python -I -B -X utf8 -m unittest discover -s tests -v>`
- typecheck: `<e.g., npm run typecheck>`
- lint: `<e.g., npm run lint>`

## Ownership (Swarm / Multi-Agent Tracks)
- `<src/module_a/>` -> track `@worker-a` only
- `<src/module_b/>` -> track `@worker-b` only
- `<shared/core_config>` -> coordinator-approved only; requires `@verifier` sign-off

## Done Means
- Required verification commands run fresh after the final edit and exit `0`.
- Every finding or claim cites a repo-relative path and 1-based line number (`path:line`).
- Anything not executed is labeled `"not measured"` — never invent numbers.
- Workers post `@verifier [done]` with a summary under 15 lines; `@verifier` runs on a fresh context (ideally a different model).

## Never
- Never push, deploy, touch `.env*`, or edit `.agents/` / `.autonomous-state/` / `.git/hooks/`.
- Never modify files outside your assigned `owns` paths.
- Never install unpinned dependencies or run paid cloud/API commands without explicit human approval.
