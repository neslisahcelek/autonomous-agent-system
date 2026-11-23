# Machine-Readable Task State Schema (`.agent-state/task_state.json`)

Persist structured task tracking in **JSON** rather than Markdown tables to prevent structural drift across fresh-context sessions.

```json
{
  "schema_version": "1.0",
  "goal": "Concise statement of end-to-end objective",
  "base_sha": "abc1234",
  "current_sha": "abc1234",
  "updated_at": "2026-11-23T00:00:00Z",
  "non_negotiable_constraints": [
    "Zero external runtime dependencies",
    "All unit tests must pass without weakening assertions"
  ],
  "tasks": [
    {
      "id": "T-01",
      "title": "Implement input validation for config loader",
      "status": "pending",
      "owner": "primary-writer",
      "files_scope": ["src/config.py", "tests/test_config.py"],
      "acceptance_criteria": [
        "Rejects malformed JSON with explicit error",
        "Preserves backward compatibility for valid configs"
      ],
      "verification_cmd": "python -m unittest tests/test_config.py -v",
      "attempts": 0,
      "max_attempts": 3,
      "last_verdict": "INCONCLUSIVE",
      "last_evidence": null,
      "ruled_out_hypotheses": []
    }
  ]
}
```

## Valid Status Values

- `pending`: Not started.
- `in_progress`: Active atomic task (keep at most 1 active per writer).
- `passed`: Verified with fresh `exit_code == 0` evidence at `current_sha`.
- `failed`: Verification failed with concrete reproduced error trace.
- `blocked`: Requires human decision, missing credentials/tools, or hit `max_attempts`.
- `inconclusive`: Verification could not run or evidence is ambiguous.
