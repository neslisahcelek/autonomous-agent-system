---
name: autonomous-task-loop
description: >-
  Run a deterministic Plan -> Execute -> Verify -> Compact -> Handoff loop for
  multi-step engineering tasks with externalized JSON state, Git checkpoints,
  and hard doom-loop circuit breakers. Use when executing multi-file features,
  refactors, or long-running autonomous work across any repository.
---

# Autonomous Task Loop

Execute complex, multi-step work reliably without context rot, runaway retries, or unverified claims.

## Prerequisites & State Files

Before making mutations, inspect or initialize project state in `.agent-state/`:
- `.agent-state/task_state.json` — machine-readable task ledger (see [state-schema.md](./references/state-schema.md)).
- `.agent-state/PROGRESS.md` — append-only lab notes of decisions, ruled-out approaches, and observed verification output.

Verify a clean Git baseline (`git status`, `git rev-parse --short HEAD`) and record `base_sha` in `task_state.json`.

## Five-Stage Execution Cycle

1. **Plan (Read-Only):**
   - Identify the single next atomic task (`status: "pending"`) in `task_state.json`.
   - Define exact target files, invariants, and the deterministic `verification_cmd` BEFORE editing.
   - Calibrate ceremony to task size: skip heavy multi-doc specs for 1-file fixes; require an approved plan for architectural or destructive changes.
2. **Execute (Single-Threaded Writer & Code Mode First):**
   - Keep code mutations single-threaded (parallelize only read-only research/auditing subagents).
   - **Code Mode first:** Prefer running deterministic scripts/CLIs and writing bulky outputs to files rather than looping raw tool payloads through LLM turns.
   - Apply the smallest reversible diff needed to satisfy the current atomic task.
   - Never modify security policies, hooks, `.git/hooks`, or unrelated files outside task scope.
3. **Verify (Deterministic Sensors):**
   - Activate `self-verification-gate` and run `verification_cmd` fresh.
   - Require `exit_code == 0` at the current Git state before marking `status: "passed"`.
   - If verification cannot run, mark `status: "inconclusive"` and escalate—never fabricate `passed`.
4. **Compact (Proactive Anti-Rot):**
   - After completing 1–3 atomic tasks (or before context exceeds ~50% capacity), invoke `context-compaction-state` to update `task_state.json` and append concise learnings to `PROGRESS.md`.
5. **Handoff or Continue:**
   - If another specialized agent or fresh session will continue, invoke `multi-agent-handoff` and stop cleanly.

## Doom-Loop Circuit Breaker & Papercut Self-Reporting

- **3-Attempt Strategy Switch:** If the same normalized error repeats 3 times, STOP editing. Record ruled-out hypotheses in `PROGRESS.md`, gather new diagnostic evidence, or escalate as `blocked` / `inconclusive`.
- **Log Systemic Friction (`papercuts.jsonl`):** When a tool flag fails despite help text, a command exits `0` on silent failure, docs contradict runtime, or a skill/hook blocks a valid flow, append one secret-free JSON line to `.agent-state/papercuts.jsonl` (`timestamp`, `skill`, `symptom`, `tried`, `expected`, `actual`, `suggested_fix`) so owners fix the harness instead of burning future tokens on workarounds.
- **No Unattended Bare-Metal Destruction:** Never bypass `PreToolUse` approval gates, never run `--no-verify`, and never disable tests/assertions to manufacture green runs.
- **Stop Means Stop:** Respect user interrupts and circuit-breaker halts immediately.

## Error Recovery

| Failure / Symptom | Concrete Recovery Action |
| :--- | :--- |
| Same normalized error repeats 3 times | Halt edits, record ruled-out hypotheses in `.agent-state/PROGRESS.md`, and run a fresh diagnostic command or escalate as `blocked`. |
| Tool flag or doc mismatch / silent `exit 0` failure | Record a structured entry in `.agent-state/papercuts.jsonl` and switch to a verified deterministic script or inspect source directly. |
| Circuit breaker trips (`tripped: true`) | Stop immediately, report the exact `tripReason` to the operator, and await Mission Control reset or explicit guidance. |
| Dirty or conflicting Git baseline before starting | Run `git status --short` and `git diff` to isolate uncommitted work; ask the user before stashing or branching. |
