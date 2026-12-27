
"""Suite runner — queries a model (gateway or stub) and scores each task."""
from __future__ import annotations

import json
import os
import time
import urllib.request
from collections.abc import Callable

from .scorer import score_task
from .tasks import Task, load_suite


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
               answer_fn: Callable[[Task], str], out_dir: str) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    summary = {}
    for path in suite_paths:
        tasks = load_suite(path)
        category = tasks[0].category
        correct = 0
        with open(os.path.join(out_dir, f"{category}.jsonl"), "w") as out:
            for t in tasks:
                answer = answer_fn(t)
                ok = score_task(t, answer)
                correct += int(ok)
                out.write(json.dumps({"id": t.id, "ok": ok,
                                      "answer": answer[:500]}) + "\n")
        summary[category] = {"score": correct / len(tasks) if tasks else 0.0,
                             "n": len(tasks), "model": model_id,
                             "ts": int(time.time())}
        print(f"[bench] {category:<18} {correct}/{len(tasks)}")
    with open(os.path.join(out_dir, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    return summary
