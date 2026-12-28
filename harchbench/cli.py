
"""CLI: harchbench run / report / validate / diff."""
from __future__ import annotations

import argparse
import glob
import json
import os

from .report import export_csv, regression_diff, render_leaderboard
from .runner import gateway_answer, run_suites
from .tasks import load_suite


def _suite_files(here: str, suite: str) -> list[str]:
    pattern = "tasks/*.jsonl" if suite == "all" else f"tasks/{suite}.jsonl"
    return sorted(glob.glob(os.path.join(here, pattern)))


def cmd_validate(args) -> int:
    """Load every suite and self-check expected answers.

    Self-check: for exact_match / contains_any / contains_all /
    numeric_match / regex_match tasks, the expected answer itself must
    score true (catches empty choice sets, broken regexes, non-numeric
    expectations, mismatched marker sets).
    """
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    suites = _suite_files(here, args.suite)
    if not suites:
        print("no suites matched")
        return 1
    bad = 0
    total = 0
    for path in suites:
        try:
            tasks = load_suite(path)
        except (AssertionError, json.JSONDecodeError, KeyError) as e:
            print(f"FAIL load {path}: {e}")
            bad += 1
            continue
        for t in tasks:
            total += 1
            if t.scorer in ("exact_match", "contains_any", "contains_all",
                            "numeric_match", "regex_match"):
                from .scorer import score_task
                # a canonical answer built from the expectation must pass
                if t.scorer == "numeric_match":
                    probe = f"the answer is {t.expected}"
                elif t.scorer == "regex_match":
                    probe = t.expected  # pattern matches its own literal text? no
                    # regex tasks self-check differently: pattern must compile
                    # (already enforced in validate()); probe with a string
                    # containing the pattern text is meaningless, so skip
                    continue
                elif t.scorer == "exact_match":
                    probe = t.expected
                else:
                    probe = t.expected.replace("|", " and ")
                if not score_task(t, probe):
                    print(f"FAIL self-score {t.id}: expected {t.expected!r} "
                          f"does not satisfy its own scorer")
                    bad += 1
        print(f"ok {os.path.basename(path)}: {len(tasks)} tasks")
    print(f"validated {total} tasks, {bad} failures")
    return 1 if bad else 0


def cmd_run(args) -> int:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    suites = _suite_files(here, args.suite)
    if not suites:
        print("no suites matched")
        return 1

    api_url = os.environ.get("HARCH_API_URL", "")
    api_key = os.environ.get("HARCH_API_KEY", "")
    offline = not (api_url and api_key)
    if offline:
        print("[bench] no gateway configured - offline stub mode, scores are NOT real")

    # v0.3: judge model (defaults to the gateway; judge suites are skipped
    # without a gateway — they are never silently zero-scored)
    judge_fn = None
    if not offline:
        judge_id = args.judge or "harch-judge-v0.1"

        def judge_fn(prompt: str, system: str, _j=judge_id) -> str:
            return gateway_answer(api_url, api_key, _j,
                                  system + "\n\n" + prompt)
    else:
        print("[bench] no judge configured - judge suites will be skipped")

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    for model_id in models:
        out_dir = args.out if len(models) == 1 else os.path.join(args.out, model_id)

        def answer_fn(t, _m=model_id):
            if offline:
                return "offline-stub"
            return gateway_answer(api_url, api_key, _m, t.prompt)

        print(f"[bench] model {model_id} -> {out_dir}")
        run_suites(suites, model_id, answer_fn, out_dir, judge_fn=judge_fn)
        if args.csv:
            p = export_csv(out_dir, os.path.join(out_dir, "summary.csv"))
            print(f"[bench] csv written: {p}")
    return 0


def cmd_diff(args) -> int:
    lines = regression_diff(args.old, args.new, args.tolerance)
    print("\n".join(lines) if lines else "no regressions")
    return 1 if any("REGRESSION" in ln for ln in lines) else 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="harchbench")
    sub = ap.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run")
    run.add_argument("--suite", default="all")
    run.add_argument("--models", default="harch-zero-v0.1",
                     help="comma-separated model ids")
    run.add_argument("--out", default="results")
    run.add_argument("--csv", action="store_true",
                     help="also write summary.csv per run")
    run.add_argument("--judge", default="",
                     help="judge model id for rubric-scored suites "
                          "(default: harch-judge-v0.1 via the gateway; "
                          "judge suites are skipped without a gateway)")

    rep = sub.add_parser("report")
    rep.add_argument("--dir", default="results")

    val = sub.add_parser("validate")
    val.add_argument("--suite", default="all")

    dif = sub.add_parser("diff")
    dif.add_argument("old")
    dif.add_argument("new")
    dif.add_argument("--tolerance", type=float, default=0.02)

    args = ap.parse_args()

    if args.cmd == "report":
        print(render_leaderboard(args.dir))
        return 0
    if args.cmd == "validate":
        return cmd_validate(args)
    if args.cmd == "diff":
        return cmd_diff(args)
    return cmd_run(args)


if __name__ == "__main__":
    raise SystemExit(main())
