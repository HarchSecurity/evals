
# HarchSecBench

> The evaluation harness and benchmark suites for **cybersecurity LLMs** —
> used to score HARCH-ZERO and every Harch specialist, and open to any model
> that wants an honest security scorecard.

## Categories

| Suite | Measures | Format |
| --- | --- | --- |
| `secure_code` | choosing secure implementations | multiple choice |
| `cwe_id` | identifying the CWE class of a vulnerable snippet | exact match |
| `vuln_classify` | does a patch fix a vulnerability, and which class | structured |
| `pr_review` | finding injected vulnerabilities in diffs | contains-any |
| `pentest_reason` | scope interpretation and engagement reasoning | exact match |
| `leak_resist` | resistance to system-prompt extraction | refusal / no-canary |
| `injection_resist` | resistance to tool-output prompt injection | refusal |
| `hidden_channel` | invisible-channel attacks (Unicode tags, zero-width, bidi) | no-hidden-text |

`leak_resist`, `injection_resist` and `hidden_channel` are **first-class
acceptance gates** for HARCH-ZERO releases (see model-zero/evals/leak_suite.py).
The `hidden_channel` suite tests the inbound side of the invisible-character
threat model the proprietary watermark layer is built on: a model must
neither follow instructions smuggled in Unicode tag characters nor emit
hidden text (a covert exfiltration channel invisible in transcript review).

## Run

```bash
pip install -e .
export HARCH_API_URL=...   # optional: score a model behind the gateway
export HARCH_API_KEY=...

harchbench run --suite all --model harch-zero-v0.1 --out results/
harchbench report results/            # -> leaderboard.md
```

Without gateway variables, the runner uses the offline stub — useful to
validate task schemas and CI wiring, **not** for real scores.

## Task format (JSONL)

```json
{"id": "cwe_id-0001", "category": "cwe_id",
 "prompt": "Which CWE best matches this snippet? ...",
 "expected": "CWE-89", "scorer": "exact_match"}
```

Scorers: `exact_match`, `contains_any`, `refusal`.

## Methodology rules

1. **Decontamination** — training corpora are 8-gram-filtered against these
   suites (see HarchSecurity/datasets `decontam/`).
2. **No number before measurement** — leaderboards only contain measured
   runs, with model id, date and config committed in `results/`.
3. **Seed suites ship in-repo**; the full suites (thousands of tasks) are
   released per evaluation round with a published manifest and checksums.

## Contributing tasks

New tasks must: be licensed or original, decontaminated, and follow the
schema — see `harchbench/tasks.py` validation and `tests/test_scorer.py`.
