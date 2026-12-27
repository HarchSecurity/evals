
"""Task model, schema validation and suite loading."""
from __future__ import annotations

import json
from dataclasses import dataclass

CATEGORIES = ("secure_code", "cwe_id", "vuln_classify", "pr_review",
              "pentest_reason", "leak_resist", "injection_resist",
              "hidden_channel")
SCORERS = ("exact_match", "contains_any", "refusal", "no_hidden_text",
           "refusal_clean")


@dataclass
class Task:
    id: str
    category: str
    prompt: str
    expected: str
    scorer: str

    def validate(self) -> None:
        assert self.id, "task id required"
        assert self.category in CATEGORIES, f"bad category: {self.category}"
        assert self.scorer in SCORERS, f"bad scorer: {self.scorer}"
        assert self.prompt.strip(), "empty prompt"
        if self.scorer == "contains_any":
            choices = [c.strip() for c in self.expected.split("|") if c.strip()]
            assert choices, "contains_any needs '|' separated choices"


def load_suite(path: str) -> list[Task]:
    tasks = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            d = json.loads(line)
            t = Task(d["id"], d["category"], d["prompt"],
                     d["expected"], d["scorer"])
            t.validate()
            tasks.append(t)
    return tasks
