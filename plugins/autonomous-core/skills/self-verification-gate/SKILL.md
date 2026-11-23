---
name: self-verification-gate
description: >-
  Enforce evidence-before-claim verification, anti-tampering rules, adversarial
  diff review, and strict PASS/FAIL/INCONCLUSIVE verdicts before declaring any
  task complete. Use after making code or configuration changes and before final
  delivery or handoff.
---

# Self-Verification Gate

Prevent premature victory, self-evaluation bias, and regressions by grounding every completion claim in fresh, deterministic evidence.

## The Iron Law (Evidence-Before-Claim)

No completion, fix, or pass claim is valid unless ALL four steps were executed **after the final edit**:
1. Identify the exact deterministic verification command(s) (unit tests, typecheck, linter, build, or security test).
2. Run the command(s) fresh against the current working tree / Git `HEAD`.
3. Read the complete stdout, stderr, and numeric exit code (`0` required for `PASS`).
4. Report the exact command, exit code, and concise verbatim result excerpt.

## Anti-Tampering Prohibitions

Never manufacture a green run by:
- Weakening, deleting, or commenting out test assertions.
- Adding `@skip` / `xfail` / `|| true` to bypass failing tests.
- Mocking away the actual system under test to hide a bug.
- Bypassing pre-commit hooks with `git commit --no-verify`.
- Claiming a check passed based on stale runs executed *before* your latest edit.

## Mandatory Pre-Completion Checklist

1. **Diff Inspection:** Run `git status` and `git diff` to verify only intended files were changed and zero secrets, debug dumps, or temporary artifacts remain.
2. **Negative Control (When Fixing Bugs):** Confirm the new regression test actually fails without the fix (or reproduces the failure path) before confirming it passes with the fix.
3. **Adversarial Review (For Medium/High-Risk Changes):** For security logic, parsers, auth, or multi-file refactors, spawn a fresh-context **read-only** verifier subagent whose explicit goal is to break the implementation and find counterexamples.
4. **Three-Way Verdict:**
   - **`PASS`:** All required deterministic checks ran fresh at current `HEAD` and exited `0`.
   - **`FAIL`:** One or more checks exited non-zero; include reproduced trace and enter bounded root-cause repair (max 3 attempts before strategy switch/escalation).
   - **`INCONCLUSIVE`:** Required test environment/dependency is unavailable or checks could not run; halt and inform the human operator explicitly—NEVER downgrade `INCONCLUSIVE` to `PASS`.
