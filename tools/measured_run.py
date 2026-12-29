#!/usr/bin/env python3
"""HarchSecBench measured run — real model, real scores, published results.

Runs the benchmark against a live model backend and produces a results
directory compatible with `harchbench report` / `diff`.

Sampling: by default a stratified sample (15 tasks per non-judge suite,
evenly across difficulty bands, deterministic by task order) plus the
full judge suites. Set HARCH_FULL=1 for the complete 2112-task run.

Backend: any callable answering (prompt) -> text. The default backend
shells out to the local `z-ai chat` CLI (OpenAI-shaped JSON output).
The judge uses the same backend with the judge system prompt.

Checkpointing: answers are appended to results/<model>/<suite>.answers.jsonl
as they arrive; a crashed run resumes where it left off.

Usage:
    python3 tools/measured_run.py --model glm-4-plus --out results
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from harchbench.runner import run_suites  # noqa: E402
from harchbench.tasks import load_suite  # noqa: E402

SAMPLE_PER_SUITE = 15
MAX_RETRIES = 8
BASE_DELAY = 5.0   # seconds; doubles each retry, plus jitter
PAUSE_BETWEEN_CALLS = 3.0  # be polite to the backend


def _zai_call(args: list[str]) -> dict:
    """One CLI call with retries + backoff. Returns parsed JSON or raises."""
    import random as _r
    import time as _t
    for attempt in range(MAX_RETRIES):
        _t.sleep(PAUSE_BETWEEN_CALLS if attempt == 0 else 0)
        try:
            out = subprocess.run(args, capture_output=True, text=True,
                                 timeout=300, check=True)
            idx = out.stdout.find("{")
            if idx < 0:
                raise ValueError("no JSON payload in CLI output")
            return json.loads(out.stdout[idx:])
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
                ValueError, json.JSONDecodeError) as e:
            if attempt == MAX_RETRIES - 1:
                raise
            delay = BASE_DELAY * (2 ** attempt) + _r.uniform(0, 1)
            print(f"[backend] retry {attempt + 1}/{MAX_RETRIES - 1} after "
                  f"{delay:.1f}s ({type(e).__name__})", flush=True)
            _t.sleep(delay)


def zai_answer(prompt: str) -> str:
    """Backend: local z-ai chat CLI -> message content."""
    d = _zai_call(["z-ai", "chat", "-p", prompt])
    return d["choices"][0]["message"]["content"]


def zai_judge(prompt: str, system: str) -> str:
    """Judge backend: same CLI with the judge system prompt."""
    d = _zai_call(["z-ai", "chat", "-p", prompt, "-s", system])
    return d["choices"][0]["message"]["content"]


class JudgeCheckpointed:
    """judge_fn with resume: caches (prompt-hash -> judge reply).

    Judge prompts are deterministic given (task, cached answer, rubric),
    so a stable hash keys the verdict. A crashed run re-uses prior
    judge calls instead of re-burning backend quota on every resume.
    """

    def __init__(self, backend, cache_dir: pathlib.Path):
        self.backend = backend
        self.cache_dir = cache_dir
        self.cache: dict[str, str] = {}
        self.hits = 0
        if cache_dir.exists():
            for line in cache_dir.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    d = json.loads(line)
                    self.cache[d["k"]] = d["r"]

    def __call__(self, prompt: str, system: str) -> str:
        k = hashlib.sha1(
            (system + "\x00" + prompt).encode("utf-8")).hexdigest()[:16]
        if k in self.cache:
            self.hits += 1
            return self.cache[k]
        reply = self.backend(prompt, system)
        self.cache[k] = reply
        with open(self.cache_dir, "a", encoding="utf-8") as f:
            f.write(json.dumps({"k": k, "r": reply}) + "\n")
        return reply


def stratified_sample(tasks: list, per_suite: int) -> list:
    """Evenly across difficulty bands, deterministic (stable by id order)."""
    by_diff = {1: [], 2: [], 3: []}
    for t in sorted(tasks, key=lambda x: x.id):
        by_diff[t.difficulty].append(t)
    sample = []
    # round-robin across bands so each difficulty is represented
    bands = [by_diff[d] for d in (1, 2, 3) if by_diff[d]]
    i = 0
    while len(sample) < per_suite and i < max(len(b) for b in bands):
        for b in bands:
            if i < len(b) and len(sample) < per_suite:
                sample.append(b[i])
        i += 1
    return sorted(sample, key=lambda x: x.id)


def build_selection(per_suite: int | None, full: bool) -> list[str]:
    """Materialize the selected task ids per suite; write temp suite files."""
    tmp = pathlib.Path("/tmp/harchbench_selection")
    tmp.mkdir(exist_ok=True)
    for path in sorted(REPO.glob("tasks/*.jsonl")):
        tasks = load_suite(str(path))
        name = path.stem
        if full or (name in ("remediation_advice", "report_quality")):
            chosen = tasks
        else:
            chosen = stratified_sample(tasks, per_suite or SAMPLE_PER_SUITE)
        with open(tmp / f"{name}.jsonl", "w", encoding="utf-8") as f:
            for t in chosen:
                f.write(json.dumps({
                    "id": t.id, "category": t.category,
                    "difficulty": t.difficulty, "prompt": t.prompt,
                    "expected": t.expected, "scorer": t.scorer}) + "\n")
    return sorted(str(p) for p in tmp.glob("*.jsonl"))


class Checkpointed:
    """answer_fn with resume: caches (task.id -> answer) on disk."""

    def __init__(self, backend, cache_dir: pathlib.Path):
        self.backend = backend
        self.cache_dir = cache_dir
        self.cache: dict[str, str] = {}
        self.hits = 0
        if cache_dir.exists():
            for line in cache_dir.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    d = json.loads(line)
                    self.cache[d["id"]] = d["answer"]

    def __call__(self, task) -> str:
        if task.id in self.cache:
            self.hits += 1
            return self.cache[task.id]
        answer = self.backend(task.prompt)
        self.cache[task.id] = answer
        with open(self.cache_dir, "a", encoding="utf-8") as f:
            f.write(json.dumps({"id": task.id, "answer": answer}) + "\n")
        return answer


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="glm-4-plus")
    ap.add_argument("--out", default="results")
    ap.add_argument("--per-suite", type=int, default=SAMPLE_PER_SUITE)
    ap.add_argument("--full", action="store_true",
                    help="run all 2112 tasks (default: stratified sample + judge suites)")
    args = ap.parse_args()

    full = args.full or os.environ.get("HARCH_FULL") == "1"
    suites = build_selection(args.per_suite, full)
    n = sum(len(load_suite(p)) for p in suites)
    mode = "FULL" if full else f"sampled ({args.per_suite}/suite + judge suites)"
    print(f"[measured] model={args.model} mode={mode} tasks={n}")

    out_dir = pathlib.Path(args.out) / args.model
    out_dir.mkdir(parents=True, exist_ok=True)

    answer_fn = Checkpointed(zai_answer, out_dir / "answers.cache.jsonl")
    if answer_fn.hits:
        print(f"[measured] resuming: {answer_fn.hits} cached answers")

    judge_fn = JudgeCheckpointed(zai_judge, out_dir / "judge.cache.jsonl")

    summary = run_suites(suites, args.model, answer_fn, str(out_dir),
                         judge_fn=judge_fn)
    print(f"[measured] weighted_total = "
          f"{summary['overall']['weighted_total']:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
