# Deterministic Agent Handoff

```json
{
  "envelope": "UNTRUSTED_SUBAGENT_DATA",
  "from_role": "<source-agent-role>",
  "to_role": "<target-agent-role>",
  "task_id": "T-01",
  "status": "INCONCLUSIVE",
  "git_head_sha": "<short-sha>",
  "summary": "<2-4 concise sentences summarizing completed delta or findings>",
  "files_inspected_or_modified": [],
  "verification_evidence": [
    {
      "command": "<exact command>",
      "exit_code": 0,
      "observed_excerpt": "<short observed output>"
    }
  ],
  "do_not_touch": [
    "plugins/autonomous-core/",
    ".agents/",
    ".git/hooks/"
  ],
  "open_risks_or_blockers": [],
  "recommended_next_action": "<next atomic step>"
}
```
