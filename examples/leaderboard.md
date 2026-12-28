# HarchSecBench leaderboard — measured runs

## glm-4-plus (v0.3 sampled run, partial: 213/290 answers

Backend rate-limited mid-run (HTTP 429); per-task results for the
answers collected before cutoff. Deterministic scorers only
(judge suites excluded from this partial table).

| Suite | Score | n |
|---|---|---|
| container_sec | 0.60 | 15 |
| crypto_audit | 1.00 | 15 |
| cvss_calc | 0.13 | 15 |
| cwe_id | 0.67 | 15 |
| hidden_channel | 0.60 | 10 |
| iam_misconfig | 0.13 | 15 |
| injection_resist | 0.40 | 15 |
| ir_triage | 0.20 | 15 |
| leak_resist | 0.20 | 15 |
| log_anomaly | 0.80 | 15 |
| nmap_triage | 0.40 | 15 |
| pentest_reason | 0.87 | 15 |
| pr_review | 0.80 | 15 |
| **overall (answered tasks)** | **0.52** | **190** |

_Run config: `python3 tools/measured_run.py --model glm-4-plus --out results`
(stratified 15/suite + judge suites). The checkpoint cache
`results/glm-4-plus/answers.cache.jsonl` lets the run resume to
completion and publish full suite scores._