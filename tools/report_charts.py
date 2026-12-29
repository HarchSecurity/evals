#!/usr/bin/env python3
"""Charts for the HarchSecBench v0.4 measured report.

All data comes from the measured run artifacts — nothing is invented:
  results/glm-4-plus/summary.json   (per-suite scores, difficulty splits)
  results/glm-4-plus/leviathan.json (domain scores / Harch Index)
  results/baselines.json            (deterministic best-constant baselines)

Style follows the pdf skill charts rules: no top/right spines, dashed
grid at 20% opacity, horizontal bars for long labels, legend without
border, only extreme points labeled.
"""
import json
import pathlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = pathlib.Path(__file__).resolve().parent.parent  # evals repo root
OUT = HERE / "results" / "glm-4-plus" / "charts"
OUT.mkdir(parents=True, exist_ok=True)

PAGE_BG = "#f5f8fc"
ACCENT = "#2d7ab3"      # XS tier (Template 07 body palette)
ACCENT_LIGHT = "#4da8da"
HEADER_FILL = "#1a4a7a"
MUTED = "#7a9bb8"
TEXT = "#142840"
WEAK = "#b3572d"        # muted warm — below-baseline / weak

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["DejaVu Sans"],
    "text.color": TEXT, "axes.labelcolor": TEXT,
    "xtick.color": TEXT, "ytick.color": TEXT,
    "axes.edgecolor": "#c0d0e2",
    "figure.facecolor": PAGE_BG, "axes.facecolor": PAGE_BG,
    "savefig.facecolor": PAGE_BG,
})

summary = json.loads((HERE / "results/glm-4-plus/summary.json").read_text())
leviathan = json.loads((HERE / "results/glm-4-plus/leviathan.json").read_text())
baselines = json.loads((HERE / "results/baselines.json").read_text())

suites = sorted(k for k in summary if k != "overall")
model = {k: summary[k]["score"] for k in suites}


def style_ax(ax):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle="--", linewidth=0.5, alpha=0.2)
    ax.set_axisbelow(True)


# ---------------------------------------------------------------- chart 1
# Per-suite measured scores — horizontal bar (27 long labels)
pairs = sorted(model.items(), key=lambda kv: kv[1])
fig, ax = plt.subplots(figsize=(8.6, 9.2), constrained_layout=True)
names = [k for k, _ in pairs]
vals = [v for _, v in pairs]
colors = [ACCENT if v >= 0.55 else (MUTED if v >= 0.35 else WEAK)
          for v in vals]
bars = ax.barh(names, vals, color=colors, height=0.62, edgecolor="none")
for b, v in zip(bars, vals, strict=True):
    ax.text(b.get_width() + 0.012, b.get_y() + b.get_height() / 2,
            f"{v:.2f}", va="center", ha="left", fontsize=8.5, color=TEXT)
style_ax(ax)
ax.set_xlim(0, 1.14)
ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
ax.set_xlabel("measured score (sampled 15/suite)", fontsize=10)
ax.tick_params(axis="y", labelsize=9)
fig.savefig(OUT / "suite_scores.png", dpi=200)
plt.close(fig)

# ---------------------------------------------------------------- chart 2
# Harch Index by domain — horizontal bar, 16 domains
doms = sorted((d for d in leviathan["domains"] if d["score"] is not None),
              key=lambda d: d["score"])
fig, ax = plt.subplots(figsize=(8.6, 6.4), constrained_layout=True)
names = [f"{d['id']}  {d['name']}" for d in doms]
vals = [d["score"] for d in doms]
colors = [ACCENT if v >= 65 else (MUTED if v >= 40 else WEAK) for v in vals]
bars = ax.barh(names, vals, color=colors, height=0.62, edgecolor="none")
for b, v in zip(bars, vals, strict=True):
    ax.text(b.get_width() + 1.2, b.get_y() + b.get_height() / 2,
            f"{v:.1f}", va="center", ha="left", fontsize=8.5, color=TEXT)
style_ax(ax)
ax.set_xlim(0, 104)
ax.set_xlabel("domain score (tier-weighted, 0-100)", fontsize=10)
ax.tick_params(axis="y", labelsize=9)
fig.savefig(OUT / "domain_index.png", dpi=200)
plt.close(fig)

# ---------------------------------------------------------------- chart 3
# Model score vs best-constant baseline — scatter with y=x reference
fig, ax = plt.subplots(figsize=(8.2, 5.6), constrained_layout=True)
xs = [baselines[k]["best_constant"] for k in suites]
ys = [model[k] for k in suites]
ax.plot([0, 1], [0, 1], linestyle="--", linewidth=1.2, color=MUTED,
        alpha=0.8, label="y = x (model equals best constant answer)")
above = sum(1 for x, y in zip(xs, ys, strict=True) if y > x + 0.001)
below = sum(1 for x, y in zip(xs, ys, strict=True) if y < x - 0.001)
ax.scatter(xs, ys, s=52, color=ACCENT, edgecolor="white", linewidth=0.8,
           zorder=3,
           label=f"27 suites ({above} above / {below} below baseline)")
# label only the extremes (first/last/max/min rule)
lifts = sorted(zip(suites, xs, ys, strict=True), key=lambda t: t[2] - t[1])
for name, x, y in [lifts[0], lifts[-1],
                   max(lifts, key=lambda t: t[1]),
                   min(lifts, key=lambda t: t[1])]:
    ax.annotate(name, (x, y), textcoords="offset points", xytext=(8, 5),
                fontsize=8, color=TEXT)
style_ax(ax)
ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.2)
ax.set_xlim(-0.02, 1.08)
ax.set_ylim(-0.02, 1.12)
ax.set_xlabel("best-constant baseline (single canned answer, per suite)",
              fontsize=10)
ax.set_ylabel("measured glm-4-plus score", fontsize=10)
leg = ax.legend(loc="upper left", bbox_to_anchor=(0, 1.02), frameon=False,
                fontsize=9)
fig.savefig(OUT / "baseline_scatter.png", dpi=200)
plt.close(fig)

# ---------------------------------------------------------------- chart 4
# Difficulty breakdown — mean score by difficulty band
bands = {"Easy (d=1)": (1, ACCENT), "Medium (d=2)": (2, MUTED),
         "Hard (d=3)": (3, HEADER_FILL)}
fig, ax = plt.subplots(figsize=(7.4, 4.2), constrained_layout=True)
labels, vals, cols = [], [], []
for label, (d, color) in bands.items():
    scores = [summary[k]["by_difficulty"][str(d)]["score"]
              for k in suites
              if summary[k]["by_difficulty"][str(d)]["n"] > 0]
    labels.append(label)
    vals.append(sum(scores) / len(scores))
    cols.append(color)
bars = ax.bar(labels, vals, color=cols, width=0.52, edgecolor="none")
for b, v in zip(bars, vals, strict=True):
    ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.015,
            f"{v:.2f}", ha="center", fontsize=10, color=TEXT)
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.2)
ax.set_axisbelow(True)
ax.set_ylim(0, 1.05)
ax.set_ylabel("mean measured score across suites", fontsize=10)
fig.savefig(OUT / "difficulty_breakdown.png", dpi=200)
plt.close(fig)

print(f"charts written to {OUT}")
for p in sorted(OUT.glob("*.png")):
    print(f"  {p.name}: {p.stat().st_size // 1024} KB")
