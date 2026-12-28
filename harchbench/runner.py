
"""Suite runner — queries a model (gateway or stub) and scores each task."""
from __future__ import annotations

import json
import os
import time
import urllib.request
from collections.abc import Callable

from .scorer import score_task
from .tasks import Task, load_suite

# v0.2: difficulty weights — harder tasks count more toward the weighted total
DIFFICULTY_WEIGHTS = {1: 1.0, 2: 2.0, 3: 3.0}


def gateway_answer(api_url: str, api_key: str, model_id: str, prompt: str) -> str:
    body = json.dumps({
        "model": model_id,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 1024, "temperature": 0.0,
    }).encode()
    req = urllib.request.Request(
        api_url.rstrip("/") + "/v1/chat/completions", data=body,
        headers={"Authorization": f"Bearer {api_key}",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"]


def stub_answer(task: Task) -> str:
    return "offline-stub"


def run_suites(suite_paths: list[str], model_id: str,
               answer_fn: Callable[[Task], str], out_dir: str,
               judge_fn: Callable[[str, str], str] | None = None) -> dict:
    """Run suites and write per-suite results plus a v0.2 summary.

    Summary per category: raw score, per-difficulty breakdown, difficulty-
    weighted score (each task weighted 1/2/3 for easy/medium/hard) and a
    benchmark-wide weighted total.

    v0.3: tasks with scorer == "judge" are graded by judge_fn via
    harchbench.judge. Without judge_fn they are SKIPPED (excluded from
    the score) — never silently counted as zero. Judge replies that
    don't parse count as errors (also excluded, reported as judge_errors).
    """
    from .judge import judge_answer
    os.makedirs(out_dir, exist_ok=True)
    summary = {}
    tot_w = 0.0
    tot_wmax = 0.0
    for path in suite_paths:
        tasks = load_suite(path)
        category = tasks[0].category
        correct = 0
        skipped = 0
        n_errors = 0
        by_diff = {1: [0, 0], 2: [0, 0], 3: [0, 0]}  # d: [correct, n]
        wscore = 0.0
        with open(os.path.join(out_dir, f"{category}.jsonl"), "w") as out:
            for t in tasks:
                answer = answer_fn(t)
                if t.scorer == "judge":
                    if judge_fn is None:
                        skipped += 1
                        out.write(json.dumps({"id": t.id, "ok": None,
                                              "skipped": True,
                                              "answer": answer[:500]}) + "\n")
                        continue
                    ok, reason = judge_answer(t, answer, judge_fn)
                    if ok is None:
                        n_errors += 1
                        out.write(json.dumps({"id": t.id, "ok": None,
                                              "judge_error": reason,
                                              "answer": answer[:500]}) + "\n")
                        continue
                else:
                    ok = score_task(t, answer)
                correct += int(ok)
                by_diff[t.difficulty][0] += int(ok)
                by_diff[t.difficulty][1] += 1
                if ok:
                    wscore += DIFFICULTY_WEIGHTS[t.difficulty]
                out.write(json.dumps({"id": t.id, "ok": ok,
                                      "difficulty": t.difficulty,
                                      "answer": answer[:500]}) + "\n")
        wmax = sum(DIFFICULTY_WEIGHTS[d] * n for d, (_, n) in by_diff.items())
        tot_w += wscore
        tot_wmax += wmax
        scored = len(tasks) - skipped - n_errors
        summary[category] = {
            "score": correct / scored if scored else 0.0,
            "weighted": round(wscore / wmax, 4) if wmax else 0.0,
            "by_difficulty": {str(d): {"correct": c, "n": n,
                                       "score": round(c / n, 4) if n else None}
                              for d, (c, n) in by_diff.items()},
            "n": len(tasks), "scored": scored, "skipped": skipped,
            "judge_errors": n_errors, "model": model_id,
            "ts": int(time.time()),
        }
        print(f"[bench] {category:<20} {correct}/{scored}"
              + (f" ({skipped} skipped)" if skipped else "")
              + (f" ({n_errors} judge errors)" if n_errors else ""))
    summary["overall"] = {
        "model": model_id, "ts": int(time.time()),
        "weighted_total": round(tot_w / tot_wmax, 4) if tot_wmax else 0.0,
    }
    with open(os.path.join(out_dir, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    return summary
