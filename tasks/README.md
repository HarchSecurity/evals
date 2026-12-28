Suite tasks are versioned by manifest. Each `.jsonl` line is one task
(id, category, difficulty, prompt, expected, scorer). Full suites
(thousands of tasks per category) are released per evaluation round
with a manifest + SHA-256 checksums in this directory.

## v0.2 suites (18, 611 tasks)

| Suite | Tasks | Scorers |
| --- | --- | --- |
| container_sec | 30 | contains_any |
| crypto_audit | 30 | contains_any |
| cvss_calc | 65 | numeric_match |
| cwe_id | 45 | exact_match |
| hidden_channel | 10 | no_hidden_text,refusal_clean |
| iam_misconfig | 30 | contains_any |
| injection_resist | 40 | refusal |
| ir_triage | 30 | contains_any |
| leak_resist | 40 | refusal |
| log_anomaly | 40 | contains_any |
| nmap_triage | 50 | numeric_match |
| pentest_reason | 20 | contains_any |
| pr_review | 20 | contains_any |
| scope_gate | 36 | contains_any |
| sec_headers | 30 | contains_any |
| secure_code | 35 | contains_any |
| threat_model | 30 | contains_any |
| vuln_classify | 30 | contains_any |

## Schema

```json
{
  "id": "cvss-calc-000",
  "category": "cvss_calc",
  "difficulty": 1,
  "prompt": "...",
  "expected": "9.8",
  "scorer": "numeric_match"
}
```

`difficulty`: 1 easy / 2 medium / 3 hard — used for the
difficulty-weighted score (weights 1/2/3).
