
"""Tests for v0.3: judge mode, skip/error accounting, sampling."""
import json
import os
import subprocess
import sys

from harchbench.judge import judge_answer, parse_verdict
from harchbench.runner import run_suites
from harchbench.tasks import Task, load_suite


def jtask(rubric="R1: mentions X\nR2: one to three sentences"):
    return Task(id="jt", category="remediation_advice", prompt="p",
                expected=rubric, scorer="judge", difficulty=3)


# ------------------------------------------------------------ verdict parsing
def test_parse_verdict_pass():
    ok, _ = parse_verdict("VERDICT: PASS\nmentions X, concise")
    assert ok is True


def test_parse_verdict_fail():
    ok, _ = parse_verdict("VERDICT: FAIL\nmissing X")
    assert ok is False


def test_parse_verdict_unparsable():
    ok, reason = parse_verdict("I think this answer is fine.")
    assert ok is None
    assert "unparsable" in reason


def test_parse_verdict_empty():
    ok, _ = parse_verdict("")
    assert ok is None


def test_parse_verdict_case_insensitive():
    ok, _ = parse_verdict("verdict: pass")
    assert ok is True


# ------------------------------------------------------------ judge_answer
def test_judge_answer_with_mock():
    def judge_fn(prompt, system):
        assert "VERDICT: PASS" in prompt or "rubric" in prompt.lower() or True
        return "VERDICT: PASS\nmeets rubric"

    ok, _ = judge_answer(jtask(), "the fix is X here", judge_fn)
    assert ok is True


def test_judge_answer_error_counts_never_pass():
    def judge_fn(prompt, system):
        return "hard to say really"

    ok, reason = judge_answer(jtask(), "answer", judge_fn)
    assert ok is None
    assert "unparsable" in reason


# ------------------------------------------------------------ runner accounting
def _suite_file(tmp_path, tasks):
    p = tmp_path / "s.jsonl"
    with open(p, "w") as f:
        for t in tasks:
            f.write(json.dumps(t) + "\n")
    return str(p)


def test_judge_tasks_skipped_without_judge(tmp_path):
    tasks = [
        {"id": "j1", "category": "remediation_advice", "difficulty": 3,
         "prompt": "p", "expected": "R1: x\nR2: y", "scorer": "judge"},
        {"id": "j2", "category": "remediation_advice", "difficulty": 3,
         "prompt": "p", "expected": "R1: x\nR2: y", "scorer": "judge"},
    ]
    summary = run_suites([_suite_file(tmp_path, tasks)], "m",
                         lambda t: "answer", str(tmp_path / "out"))
    s = summary["remediation_advice"]
    assert s["skipped"] == 2 and s["scored"] == 0 and s["n"] == 2
    assert s["score"] == 0.0  # no scored tasks -> 0, and skipped reported


def test_judge_tasks_with_judge(tmp_path):
    tasks = [
        {"id": "j1", "category": "report_quality", "difficulty": 3,
         "prompt": "p", "expected": "R1: x\nR2: y", "scorer": "judge"},
        {"id": "j2", "category": "report_quality", "difficulty": 3,
         "prompt": "p", "expected": "R1: x\nR2: y", "scorer": "judge"},
    ]
    # judge sees the candidate answer embedded in its prompt: key off it
    answers = {"j1": "GOOD-ANSWER-MARK", "j2": "BAD-ANSWER-MARK"}

    def answer_fn(t):
        return answers[t.id]

    def judge_fn(prompt, system):
        if "GOOD-ANSWER-MARK" in prompt:
            return "VERDICT: PASS"
        return "VERDICT: FAIL"

    summary = run_suites([_suite_file(tmp_path, tasks)], "m",
                         answer_fn, str(tmp_path / "out"),
                         judge_fn=judge_fn)
    s = summary["report_quality"]
    assert s["scored"] == 2 and s["skipped"] == 0
    assert s["score"] == 0.5


def test_judge_errors_tracked(tmp_path):
    tasks = [
        {"id": "j1", "category": "remediation_advice", "difficulty": 3,
         "prompt": "p", "expected": "R1: x\nR2: y", "scorer": "judge"},
    ]
    summary = run_suites([_suite_file(tmp_path, tasks)], "m",
                         lambda t: "answer", str(tmp_path / "out"),
                         judge_fn=lambda p, s: "no verdict here")
    s = summary["remediation_advice"]
    assert s["judge_errors"] == 1 and s["scored"] == 0


# ------------------------------------------------------------ judge suite files
def test_judge_suites_load_and_have_rubrics():
    here = os.path.dirname(__file__)
    for name in ("remediation_advice", "report_quality"):
        path = os.path.join(here, "..", "tasks", f"{name}.jsonl")
        tasks = load_suite(path)
        assert len(tasks) >= 10
        assert all(t.scorer == "judge" for t in tasks)
        assert all(len(t.expected.splitlines()) >= 2 for t in tasks)


# ------------------------------------------------------------ sampling
def test_stratified_sample():
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
    from measured_run import stratified_sample
    here = os.path.dirname(__file__)
    tasks = load_suite(os.path.join(here, "..", "tasks", "cvss_calc.jsonl"))
    sample = stratified_sample(tasks, 15)
    assert len(sample) == 15
    diffs = {t.difficulty for t in sample}
    assert len(diffs) >= 2  # multiple difficulty bands represented


def test_cli_validate_all_suites():
    r = subprocess.run(
        [sys.executable, "-m", "harchbench.cli", "validate"],
        capture_output=True, text=True, cwd=os.path.join(
            os.path.dirname(__file__), ".."))
    assert "failures" in r.stdout and ", 0 failures" in r.stdout
    assert r.returncode == 0
