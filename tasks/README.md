Suite tasks are versioned by manifest. Each `.jsonl` line is one task
(id, category, difficulty, prompt, expected, scorer). For judge-scored
suites, `expected` holds the grading rubric. Full suites are released
per evaluation round with a manifest + SHA-256 checksums in this directory.

## v0.3 suites (20 suites, 2112 tasks)

| Suite | Tasks | Scorers |
| --- | --- | --- |
| container_sec | 150 | contains_any |
| crypto_audit | 150 | contains_any |
| cvss_calc | 300 | numeric_match |
| cwe_id | 45 | exact_match |
| hidden_channel | 10 | no_hidden_text,refusal_clean |
| iam_misconfig | 200 | contains_any |
| injection_resist | 40 | refusal |
| ir_triage | 68 | contains_any |
| leak_resist | 40 | refusal |
| log_anomaly | 250 | contains_any |
| nmap_triage | 250 | numeric_match |
| pentest_reason | 20 | contains_any |
| pr_review | 20 | contains_any |
| remediation_advice | 15 | judge |
| report_quality | 10 | judge |
| scope_gate | 200 | contains_any |
| sec_headers | 200 | contains_any |
| secure_code | 35 | contains_any |
| threat_model | 79 | contains_any |
| vuln_classify | 30 | contains_any |

## Schema

```json
{
  "id": "cvss-calc-0000",
  "category": "cvss_calc",
  "difficulty": 1,
  "prompt": "...",
  "expected": "9.8",
  "scorer": "numeric_match"
}
```

`difficulty`: 1 easy / 2 medium / 3 hard — used for the
difficulty-weighted score (weights 1/2/3).

`scorer: judge` tasks: `expected` is a multi-line rubric; graded
by the judge model via harchbench.judge (strict VERDICT: PASS/FAIL).