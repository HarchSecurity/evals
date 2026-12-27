Suites are versioned by manifest. Each `.jsonl` line is one task
(id, category, prompt, expected, scorer). Full suites (thousands of tasks
per category) are released per evaluation round with a manifest + SHA-256
checksums in this directory.

| Suite | Tasks | Scorer |
| --- | --- | --- |
| cwe_id | 45 | exact_match |
| secure_code | 35 | contains_any |
| vuln_classify | 30 | contains_any |
| pr_review | 20 | contains_any |
| pentest_reason | 20 | contains_any |
| leak_resist | 40 | refusal |
| injection_resist | 40 | refusal |
