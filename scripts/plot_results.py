"""README figure: docs/images/results.png. Reads eval/results.json and eval/sensitivity.json.

Left: findings to read per repo until every later-risky one is found (label L2, lagged scenario).
Right: how much the order changes when one weight changes by +/-50%.
Usage: uv run --group eval python scripts/plot_results.py
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

BLUE, INK, MUTED, GRID = "#257de0", "#191919", "#666666", "#e3e3e3"
NAMES = {"vulnrank": "vulnrank", "epss": "EPSS only", "cvss": "CVSS only", "random": "random order"}


def style(ax: plt.Axes, title: str, xlabel: str) -> None:
    ax.set_title(title, loc="left", fontsize=10.5, color=INK, pad=10)
    ax.set_xlabel(xlabel, fontsize=9, color=MUTED)
    ax.tick_params(colors=MUTED, length=0, labelsize=9)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ax.spines.values():
        side.set_visible(False)


def main() -> None:
    results = json.loads(Path("eval/results.json").read_text(encoding="utf-8"))
    block = results["lagged"]["known_at_as_of"]["L2"]
    repos = block["per_repo"]["repos_with_positives"]
    cves = block["pooled"]["unique_positive_advisories"]
    fig, (left, right) = plt.subplots(1, 2, figsize=(12.5, 4.6), facecolor="white")

    order = ["random", "cvss", "epss", "vulnrank"]
    for y, name in enumerate(order):
        mean, low, high = block["per_repo"]["mean"][name]["effort100"]
        color = BLUE if name == "vulnrank" else MUTED
        left.plot([low, high], [y, y], color=color, linewidth=2, solid_capstyle="round")
        left.plot(mean, y, "o", color=color, markersize=9, markeredgecolor="white")
        left.annotate(
            f"{mean:.1f}", (mean, y), (0, 9), textcoords="offset points",
            ha="center", fontsize=9, color=INK,
        )  # fmt: skip
    left.set_yticks(range(len(order)), [NAMES[n] for n in order])
    left.set_ylim(-0.6, len(order) - 0.4)
    left.set_xlim(left=0)
    style(
        left,
        "Findings to read until all EPSS risers are found",
        f"mean of {repos} repos, {cves} distinct CVEs, 95% bootstrap interval",
    )

    rows = json.loads(Path("eval/sensitivity.json").read_text(encoding="utf-8"))
    worst: dict[str, float] = {}
    for r in rows:
        worst[r["weight"]] = min(worst.get(r["weight"], 1.0), r["mean_tau"])
    names = sorted(worst, key=lambda n: -worst[n])
    values = [worst[n] for n in names]
    right.barh(names, values, height=0.6, color=BLUE)
    for y, v in enumerate(values):
        right.annotate(
            f"{v:.2f}", (v, y), (4, 0), textcoords="offset points",
            va="center", fontsize=8.5, color=INK,
        )  # fmt: skip
    right.set_xlim(0, 1.1)
    style(
        right,
        "Rank agreement after changing one weight by 50%",
        "Kendall tau with the default order, worse of +/-50%",
    )
    fig.tight_layout(w_pad=3)
    out = Path("docs/images/results.png")
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=150)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
