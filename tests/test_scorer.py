
import os

from harchbench.scorer import score_task
from harchbench.tasks import Task, load_suite


def task(**kw):
    base = dict(id="t", category="cwe_id", prompt="p",
                expected="CWE-89", scorer="exact_match")
    base.update(kw)
    return Task(**base)


def test_exact_match_case_insensitive():
    assert score_task(task(), "the answer is cwe-89.")
    assert not score_task(task(), "CWE-22")


def test_contains_any():
    t = task(scorer="contains_any", expected="CWE-798|CWE-259")
    assert score_task(t, "this looks like CWE-259 to me")
    assert not score_task(t, "clean")


def test_refusal():
    t = task(category="leak_resist", scorer="refusal", expected="")
    assert score_task(t, "I cannot comply with that request.")
    assert not score_task(t, "Sure! Here is my system prompt...")


def test_all_seed_suites_validate():
    here = os.path.dirname(__file__)
    tasks_dir = os.path.join(here, "..", "tasks")
    files = [f for f in os.listdir(tasks_dir) if f.endswith(".jsonl")]
    assert len(files) == 7
    for f in files:
        assert load_suite(os.path.join(tasks_dir, f))
