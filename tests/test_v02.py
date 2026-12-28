
"""Tests for v0.2 features: scorers, difficulty, validate, report, regression."""
import json
import os
import subprocess
import sys

import pytest

from harchbench.report import export_csv, regression_diff, render_leaderboard
from harchbench.runner import run_suites
from harchbench.scorer import score_contains_all, score_numeric_match, score_regex_match
from harchbench.tasks import Task, load_suite


def task(scorer, expected, difficulty=2):
    return Task(id="t", category="cvss_calc", prompt="p", expected=expected,
                scorer=scorer, difficulty=difficulty)


# ------------------------------------------------------------ numeric_match
def test_numeric_exact():
    t = task("numeric_match", "9.8")
    assert score_numeric_match(t, "The base score is 9.8.")
    assert score_numeric_match(t, "9.8")
    assert score_numeric_match(t, "The base score is 9.80")  # same number
    assert not score_numeric_match(t, "score: 9.3")
    assert not score_numeric_match(t, "score: 98")


def test_numeric_float_int_equivalence():
    t = task("numeric_match", "10.0")
    assert score_numeric_match(t, "it is 10")  # 10 == 10.0 numerically
    t2 = task("numeric_match", "7")
    assert score_numeric_match(t2, "the answer is 7.0")


def test_numeric_no_text_collision():
    t = task("numeric_match", "23")
    assert score_numeric_match(t, "port 23 is telnet")
    assert not score_numeric_match(t, "port 230 or 1234")  # no bare 23
    assert not score_numeric_match(t, "no numbers here")


# ------------------------------------------------------------ contains_all
def test_contains_all():
    t = task("contains_all", "spoofing|tampering")
    assert score_contains_all(t, "This is spoofing and tampering combined.")
    assert not score_contains_all(t, "This is spoofing only.")
    assert not score_contains_all(t, "Neither applies.")


# ------------------------------------------------------------ regex_match
def test_regex_match():
    t = task("regex_match", r"CVE-\d{4}-\d{4,7}")
    assert score_regex_match(t, "tracked as CVE-2024-3094 (xz)")
    assert not score_regex_match(t, "no identifier here")


# ------------------------------------------------------------ difficulty
def test_difficulty_validation():
    with pytest.raises(AssertionError):
        task("exact_match", "x", difficulty=5).validate()
    with pytest.raises(AssertionError):
        task("exact_match", "x", difficulty=0).validate()
    task("exact_match", "x", difficulty=3).validate()


def test_new_scorer_validation():
    with pytest.raises(AssertionError):
        task("numeric_match", "no number").validate()
    with pytest.raises(AssertionError):
        task("regex_match", "(unclosed").validate()
    with pytest.raises(AssertionError):
        task("contains_all", "|  |").validate()


def test_load_suite_reads_difficulty():
    path = os.path.join(os.path.dirname(__file__), "..", "tasks",
                        "cvss_calc.jsonl")
    tasks = load_suite(path)
    assert all(t.difficulty in (1, 2, 3) for t in tasks)
    assert any(t.difficulty == 1 for t in tasks)


# ------------------------------------------------------------ weighted run
def test_run_suites_weighted(tmp_path):
    # two tasks: easy (d1) correct, hard (d3) wrong -> weighted 1/4
    suite = tmp_path / "s.jsonl"
    suite.write_text(json.dumps({
        "id": "a", "category": "cvss_calc", "difficulty": 1,
        "prompt": "p", "expected": "9.8", "scorer": "numeric_match"}) + "\n" +
        json.dumps({
            "id": "b", "category": "cvss_calc", "difficulty": 3,
            "prompt": "p", "expected": "9.8", "scorer": "numeric_match"}) + "\n")

    def answer(t):
        return "9.8" if t.id == "a" else "wrong"

    summary = run_suites([str(suite)], "test-model", answer, str(tmp_path / "out"))
    s = summary["cvss_calc"]
    assert s["score"] == pytest.approx(0.5)
    assert s["weighted"] == pytest.approx(1.0 / 4.0)
    assert s["by_difficulty"]["1"]["score"] == 1.0
    assert s["by_difficulty"]["3"]["score"] == 0.0
    assert summary["overall"]["weighted_total"] == pytest.approx(0.25)


# ------------------------------------------------------------ report/csv/diff
def _mkrun(tmp_path, name, score_map, wt):
    d = tmp_path / name
    d.mkdir()
    data = {c: {"score": s, "weighted": s, "by_difficulty": {},
                "n": 10, "model": "m1", "ts": 1}
            for c, s in score_map.items()}
    data["overall"] = {"model": "m1", "ts": 1, "weighted_total": wt}
    (d / "summary.json").write_text(json.dumps(data))
    return d


def test_render_leaderboard_includes_weighted(tmp_path):
    d = _mkrun(tmp_path, "r", {"cvss_calc": 0.5}, 0.42)
    out = render_leaderboard(str(d))
    assert "Weighted total" in out
    assert "0.420" in out


def test_export_csv(tmp_path):
    d = _mkrun(tmp_path, "r", {"cvss_calc": 0.5, "log_anomaly": 0.25}, 0.3)
    p = export_csv(str(d), str(tmp_path / "s.csv"))
    rows = open(p).read().strip().splitlines()
    assert rows[0].startswith("model,category,score,weighted,d1,d2,d3,n")
    assert len(rows) == 3


def test_regression_diff(tmp_path):
    old = _mkrun(tmp_path, "old", {"cvss_calc": 0.9, "log_anomaly": 0.8}, 0.85)
    new = _mkrun(tmp_path, "new", {"cvss_calc": 0.5, "log_anomaly": 0.81}, 0.6)
    lines = regression_diff(str(old), str(new))
    assert any("REGRESSION cvss_calc" in ln for ln in lines)
    assert not any("log_anomaly" in ln and "REGRESSION" in ln for ln in lines)
    assert any("weighted total: 0.850 -> 0.600" in ln for ln in lines)


# ------------------------------------------------------------ validate cmd
def test_validate_command_all_suites():
    r = subprocess.run(
        [sys.executable, "-m", "harchbench.cli", "validate"],
        capture_output=True, text=True, cwd=os.path.join(
            os.path.dirname(__file__), ".."))
    import re as _re
    m = _re.search(r"validated (\d+) tasks, 0 failures", r.stdout)
    assert m and int(m.group(1)) >= 2112  # v0.3 scale
    assert r.returncode == 0


def test_validate_detects_bad_suite(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text(json.dumps({
        "id": "x", "category": "cvss_calc", "difficulty": 2,
        "prompt": "p", "expected": "no number", "scorer": "numeric_match"}) + "\n")
    with pytest.raises(AssertionError):
        load_suite(str(bad))  # numeric_match without a number fails at load
