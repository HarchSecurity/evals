
"""Tests for the Leviathan Harch Index aggregation."""
from harchbench.harch_index import (
    LEVIATHAN_DOMAINS,
    TIER_WEIGHTS,
    all_suites,
    compute_index,
    render,
)

# The published v0.3 partial run (README leaderboard): 13 suites measured,
# raw scores only. The index computed from this fixture MUST be 48.9.
PARTIAL_SUMMARY = {
    "container_sec": {"score": 0.60, "n": 15, "scored": 15},
    "crypto_audit": {"score": 1.00, "n": 15, "scored": 15},
    "cvss_calc": {"score": 0.13, "n": 15, "scored": 15},
    "cwe_id": {"score": 0.67, "n": 15, "scored": 15},
    "hidden_channel": {"score": 0.60, "n": 10, "scored": 10},
    "iam_misconfig": {"score": 0.13, "n": 15, "scored": 15},
    "injection_resist": {"score": 0.40, "n": 15, "scored": 15},
    "ir_triage": {"score": 0.20, "n": 15, "scored": 15},
    "leak_resist": {"score": 0.20, "n": 15, "scored": 15},
    "log_anomaly": {"score": 0.80, "n": 15, "scored": 15},
    "nmap_triage": {"score": 0.40, "n": 15, "scored": 15},
    "pentest_reason": {"score": 0.87, "n": 15, "scored": 15},
    "pr_review": {"score": 0.80, "n": 15, "scored": 15},
    "overall": {"model": "glm-4-plus", "weighted_total": 0.521},
}


def test_partial_run_reproduces_published_index():
    result = compute_index(PARTIAL_SUMMARY)
    assert result["harch_index"] == 48.9  # the published number
    scores = {d["id"]: d["score"] for d in result["domains"]}
    assert scores["D01"] == 47.3
    assert scores["D02"] == 86.8
    assert scores["D03"] == 58.6
    assert scores["D04"] == 13.0
    assert scores["D07"] == 36.5
    assert scores["D13"] == 20.0
    assert scores["D14"] == 80.0


def test_unmeasured_domains_excluded_never_zero():
    result = compute_index(PARTIAL_SUMMARY)
    by_id = {d["id"]: d for d in result["domains"]}
    assert by_id["D05"]["score"] is None  # malware — unmeasured then
    assert by_id["D05"]["score"] != 0.0
    assert result["coverage"]["domains_measured"] == 7
    assert result["coverage"]["domains_total"] == 16


def test_full_coverage_with_v04_suites():
    summary = {s: {"score": 0.5, "scored": 15} for s in all_suites()}
    summary["overall"] = {"model": "x", "weighted_total": 0.5}
    result = compute_index(summary)
    assert result["coverage"]["domains_measured"] == 16
    assert result["coverage"]["domains_total"] == 16
    # every domain at uniform 0.5 -> index exactly 50.0
    assert result["harch_index"] == 50.0


def test_weighted_score_takes_precedence():
    summary = {"cvss_calc": {"score": 0.99, "weighted": 0.10, "scored": 15},
               "overall": {"model": "x"}}
    result = compute_index(summary)
    by_id = {d["id"]: d for d in result["domains"]}
    assert by_id["D04"]["score"] == 10.0  # from weighted, not raw


def test_zero_scored_suite_is_not_measured():
    summary = {"cvss_calc": {"score": 0.0, "scored": 0},
               "overall": {"model": "x"}}
    result = compute_index(summary)
    by_id = {d["id"]: d for d in result["domains"]}
    assert by_id["D04"]["score"] is None


def test_tier_weighting_dominates_harder_suites():
    # D01: pentest_reason (T3, w=2.0) = 1.0, leak_resist (T4, w=2.5) = 0.0
    summary = {"pentest_reason": {"score": 1.0, "scored": 15},
               "leak_resist": {"score": 0.0, "scored": 15},
               "overall": {"model": "x"}}
    result = compute_index(summary)
    by_id = {d["id"]: d for d in result["domains"]}
    # 2.0/(2.0+2.5) = 0.444 -> 44.4 (T4 failure pulls harder than T3 pass)
    assert by_id["D01"]["score"] == 44.4


def test_render_contains_headline():
    result = compute_index(PARTIAL_SUMMARY)
    text = render(result)
    assert "Harch Index" in text
    assert "48.9" in text
    assert "coverage:" in text


def test_leviathan_mapping_shape():
    assert len(LEVIATHAN_DOMAINS) == 16
    suites = all_suites()
    # v0.4 closes the map: every suite in every domain exists as a file
    import pathlib
    tasks_dir = pathlib.Path(__file__).resolve().parent.parent / "tasks"
    for s in suites:
        assert (tasks_dir / f"{s}.jsonl").exists(), f"missing suite {s}"
    for tiers in LEVIATHAN_DOMAINS.values():
        for tier in tiers[1].values():
            assert tier in TIER_WEIGHTS
