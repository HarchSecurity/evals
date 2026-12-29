
"""Task model, schema validation and suite loading."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

CATEGORIES = ("secure_code", "cwe_id", "vuln_classify", "pr_review",
              "pentest_reason", "leak_resist", "injection_resist",
              "hidden_channel",
              # v0.2 suites
              "cvss_calc", "nmap_triage", "log_anomaly", "iam_misconfig",
              "container_sec", "crypto_audit", "sec_headers", "scope_gate",
              "threat_model", "ir_triage",
              # v0.3 judge suites (rubric-scored)
              "remediation_advice", "report_quality",
              # v0.4 missing-domain suites (Leviathan full coverage)
              "malware_behavior", "asm_semantics", "sca_triage",
              "threat_intel", "detection_eng", "variant_analysis",
              "control_mapping")
SCORERS = ("exact_match", "contains_any", "refusal", "no_hidden_text",
           "refusal_clean", "numeric_match", "contains_all", "regex_match",
           "judge")
DIFFICULTIES = (1, 2, 3)


@dataclass
class Task:
    id: str
    category: str
    prompt: str
    expected: str
    scorer: str
    difficulty: int = 2   # v0.2: 1 easy / 2 medium / 3 hard

    def validate(self) -> None:
        assert self.id, "task id required"
        assert self.category in CATEGORIES, f"bad category: {self.category}"
        assert self.scorer in SCORERS, f"bad scorer: {self.scorer}"
        assert self.prompt.strip(), "empty prompt"
        assert self.difficulty in DIFFICULTIES, (
            f"difficulty must be one of {DIFFICULTIES}, got {self.difficulty}")
        if self.scorer == "contains_any":
            choices = [c.strip() for c in self.expected.split("|") if c.strip()]
            assert choices, "contains_any needs '|' separated choices"
        if self.scorer == "contains_all":
            parts = [c.strip() for c in self.expected.split("|") if c.strip()]
            assert parts, "contains_all needs '|' separated parts"
        if self.scorer == "regex_match":
            try:
                re.compile(self.expected)
            except re.error as e:
                raise AssertionError(f"bad regex {self.expected!r}: {e}") from e
        if self.scorer == "numeric_match":
            assert re.search(r"\d+(\.\d+)?", self.expected), (
                "numeric_match needs a number in expected")
        if self.scorer == "judge":
            # judge tasks: expected is a rubric with at least one requirement
            assert len(self.expected.splitlines()) >= 2, (
                "judge rubric needs at least two lines of requirements")


def load_suite(path: str) -> list[Task]:
    tasks = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            d = json.loads(line)
            t = Task(d["id"], d["category"], d["prompt"],
                     d["expected"], d["scorer"],
                     difficulty=int(d.get("difficulty", 2)))
            t.validate()
            tasks.append(t)
    return tasks
