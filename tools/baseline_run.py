#!/usr/bin/env python3
"""HarchSecBench baselines — deterministic, offline, no model calls.

Computes two reference points for every suite so measured model scores
have honest context:

  best_constant : the single answer string (drawn from the suite's own
                  expected-value vocabulary) that scores highest when
                  used for EVERY task. A model must beat this to show
                  any real per-task reasoning.
  uniform_random: expected score of answering each task with a uniformly
                  random draw from the suite's expected-value vocabulary,
                  computed EXACTLY (no sampling noise).

Both are computed on the same stratified 15-per-suite selection the
measured runs use (judge suites full, hidden_channel capped at 10), so
the numbers line up with results/<model>/summary.json.

Usage:
    python3 tools/baseline_run.py --out results/baselines.json
    python3 tools/baseline_run.py --compare results/glm-4-plus/summary.json
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harchbench.scorer import score_task  # noqa: E402
from harchbench.tasks import Task, load_suite  # noqa: E402

SAMPLE_PER_SUITE = 15
JUDGE_SUITES = ("remediation_advice", "report_quality")


def stratified_sample(tasks: list[Task], per_suite: int) -> list[Task]:
    """Same deterministic selection as tools/measured_run.py."""
    by_diff = {1: [], 2: [], 3: []}
    for t in sorted(tasks, key=lambda x: x.id):
        by_diff[t.difficulty].append(t)
    sample = []
    bands = [by_diff[d] for d in (1, 2, 3) if by_diff[d]]
    i = 0
    while len(sample) < per_suite and bands and i < max(len(b) for b in bands):
        for b in bands:
            if i < len(b) and len(sample) < per_suite:
                sample.append(b[i])
        i += 1
    return sorted(sample, key=lambda x: x.id)


def selection() -> dict[str, list[Task]]:
    out = {}
    for path in sorted(REPO.glob("tasks/*.jsonl")):
        tasks = load_suite(str(path))
        if path.stem in JUDGE_SUITES:
            out[path.stem] = tasks  # judge suites run in full
        else:
            out[path.stem] = stratified_sample(tasks, SAMPLE_PER_SUITE)
    return out


def best_constant(tasks: list[Task]) -> float:
    """Top score achievable by answering the same string for every task."""
    vocab = sorted({t.expected for t in tasks})
    if not vocab:
        return 0.0
    best = 0.0
    for candidate in vocab:
        hits = sum(1 for t in tasks if _scores(t, candidate))
        best = max(best, hits / len(tasks))
    return best


def _scores(task: Task, answer: str) -> bool:
    try:
        return score_task(task, answer)
    except Exception:  # noqa: BLE001 — defensive: never crash a baseline
        return False


def uniform_random(tasks: list[Task]) -> float:
    """Exact expected score of a uniform draw from the vocabulary."""
    vocab = sorted({t.expected for t in tasks})
    if not vocab:
        return 0.0
    total = 0.0
    for t in tasks:
        hits = sum(1 for v in vocab if _scores(t, v))
        total += hits / len(vocab)
    return total / len(tasks)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="")
    ap.add_argument("--compare", default="",
                    help="measured summary.json to sit next to the baselines")
    args = ap.parse_args()

    suites = selection()
    result = {}
    for name, tasks in suites.items():
        result[name] = {
            "n": len(tasks),
            "best_constant": round(best_constant(tasks), 4),
            "uniform_random": round(uniform_random(tasks), 4),
        }
        print(f"[baseline] {name:<20} n={len(tasks):<3} "
              f"best_constant={result[name]['best_constant']:.2f} "
              f"random={result[name]['uniform_random']:.2f}")

    if args.compare:
        with open(args.compare, encoding="utf-8") as f:
            measured = json.load(f)
        print(f"\n{'suite':<20} {'model':>7} {'best_const':>10} "
              f"{'random':>7}   verdict")
        for name, base in result.items():
            m = measured.get(name, {}).get("score")
            if m is None:
                continue
            verdict = ("ABOVE baselines" if m > base["best_constant"]
                       else "AT/BEFORE baselines")
            print(f"{name:<20} {m:>7.2f} {base['best_constant']:>10.2f} "
                  f"{base['uniform_random']:>7.2f}   {verdict}")

    if args.out:
        pathlib.Path(args.out).write_text(
            json.dumps(result, indent=2), encoding="utf-8")
        print(f"\nwritten: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
