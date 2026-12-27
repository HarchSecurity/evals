
"""Leaderboard rendering."""
from __future__ import annotations

import json
import os


def render_leaderboard(out_dir: str, title: str = "HarchSecBench leaderboard") -> str:
    summary_path = os.path.join(out_dir, "summary.json")
    data = json.load(open(summary_path))
    categories = sorted(data.keys())
    lines = [f"# {title}", "",
             "| Model | " + " | ".join(categories) + " |",
             "|---" * (len(categories) + 1) + "|"]
    models = sorted({run.get("model", "?") for run in data.values()
                     if isinstance(run, dict)})
    for m in models:
        row = [m]
        for c in categories:
            run = data.get(c, {})
            row.append(f"{run.get('score', 0):.2f}" if run.get("model") == m else "-")
        lines.append("| " + " | ".join(row) + " |")
    lines += ["", "_Scores are measured runs only — see methodology in README._"]
    return "\n".join(lines)
