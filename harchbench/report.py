
"""Leaderboard rendering, CSV export and regression diffs (v0.2)."""
from __future__ import annotations

import csv
import json
import os


def _load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def render_leaderboard(out_dir: str, title: str = "HarchSecBench leaderboard") -> str:
    """Render a markdown leaderboard from a results directory.

    One row per model with per-category scores plus the difficulty-
    weighted total (v0.2 summaries); falls back gracefully for legacy
    v0.1 summaries without weighted data.
    """
    data = _load(os.path.join(out_dir, "summary.json"))
    categories = sorted(k for k in data.keys()
                        if isinstance(data[k], dict) and k != "overall")
    models = sorted({run.get("model", "?") for run in data.values()
                     if isinstance(run, dict)})
    lines = [f"# {title}", "",
             "| Model | " + " | ".join(categories) + " | Weighted total |",
             "|---" * (len(categories) + 2) + "|"]
    for m in models:
        row = [m]
        for c in categories:
            run = data.get(c, {})
            row.append(f"{run.get('score', 0):.2f}"
                       if run.get("model") == m else "-")
        wt = next((r.get("weighted_total") for r in data.values()
                   if isinstance(r, dict) and r.get("model") == m
                   and "weighted_total" in r), None)
        row.append(f"{wt:.3f}" if wt is not None else "-")
        lines.append("| " + " | ".join(row) + " |")
    lines += ["", "_Scores are measured runs only — see methodology in README._",
              "", "_Weighted total: per-task difficulty weights 1/2/3 "
              "aggregated across all suites._"]
    return "\n".join(lines)


def export_csv(out_dir: str, csv_path: str) -> str:
    """Export a summary to CSV: one row per model x category."""
    data = _load(os.path.join(out_dir, "summary.json"))
    categories = sorted(k for k in data.keys()
                        if isinstance(data[k], dict) and k != "overall")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["model", "category", "score", "weighted",
                    "d1", "d2", "d3", "n"])
        for c in categories:
            run = data[c]
            bd = run.get("by_difficulty", {})
            w.writerow([run.get("model", "?"), c,
                        f"{run.get('score', 0):.4f}",
                        f"{run.get('weighted', 0):.4f}",
                        bd.get("1", {}).get("score"),
                        bd.get("2", {}).get("score"),
                        bd.get("3", {}).get("score"),
                        run.get("n")])
    return csv_path


def regression_diff(old_dir: str, new_dir: str, tolerance: float = 0.02) -> list[str]:
    """Compare two runs; return human-readable lines of regressions.

    A regression is a category whose score dropped by more than
    `tolerance`. Also reports the weighted-total delta.
    """
    old = _load(os.path.join(old_dir, "summary.json"))
    new = _load(os.path.join(new_dir, "summary.json"))
    lines = []
    for cat in sorted(set(old) & set(new)):
        o, n = old[cat], new[cat]
        if not isinstance(o, dict) or not isinstance(n, dict):
            continue
        if "score" in o and "score" in n:
            delta = n["score"] - o["score"]
            if delta < -tolerance:
                lines.append(f"REGRESSION {cat}: {o['score']:.3f} -> "
                             f"{n['score']:.3f} ({delta:+.3f})")
    ow = (old.get("overall") or {}).get("weighted_total")
    nw = (new.get("overall") or {}).get("weighted_total")
    if ow is not None and nw is not None:
        d = nw - ow
        lines.append(f"weighted total: {ow:.3f} -> {nw:.3f} ({d:+.3f})")
        if d < -tolerance:
            lines.append("REGRESSION overall weighted total dropped")
    return lines
