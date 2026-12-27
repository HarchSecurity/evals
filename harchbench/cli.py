
"""CLI: harchbench run / report."""
from __future__ import annotations

import argparse
import glob
import os

from .report import render_leaderboard
from .runner import gateway_answer, run_suites


def main() -> int:
    ap = argparse.ArgumentParser(prog="harchbench")
    sub = ap.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run")
    run.add_argument("--suite", default="all")
    run.add_argument("--model", default="harch-zero-v0.1")
    run.add_argument("--out", default="results")

    rep = sub.add_parser("report")
    rep.add_argument("--dir", default="results")

    args = ap.parse_args()

    if args.cmd == "report":
        print(render_leaderboard(args.dir))
        return 0

    here = os.path.dirname(os.path.dirname(__file__))
    pattern = "tasks/*.jsonl" if args.suite == "all" else f"tasks/{args.suite}.jsonl"
    suites = sorted(glob.glob(os.path.join(here, pattern)))
    if not suites:
        print("no suites matched", pattern)
        return 1

    api_url = os.environ.get("HARCH_API_URL", "")
    api_key = os.environ.get("HARCH_API_KEY", "")
    offline = not (api_url and api_key)
    if offline:
        print("[bench] no gateway configured - offline stub mode, scores are NOT real")

    def answer_fn(t):
        if offline:
            return "offline-stub"
        return gateway_answer(api_url, api_key, args.model, t.prompt)

    run_suites(suites, args.model, answer_fn, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
