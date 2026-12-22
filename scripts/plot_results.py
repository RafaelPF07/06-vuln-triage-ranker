"""README figure: docs/images/results.png. Reads eval/results.json and eval/kev_study.json.

Left: findings to read per repo until every later-risky one is found (label L2, lagged scenario).
Right: place of each later-exploited CVE in the list the day before CISA listed it (post-hoc).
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
MARKERS = {"vulnrank": "o", "epss": "D", "cvss": "s", "random": "x"}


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

    study = json.loads(Path("eval/kev_study.json").read_text(encoding="utf-8"))
    cves = sorted(study["per_cve"], key=lambda c: study["per_cve"][c]["kev_added"], reverse=True)
    for y, cve in enumerate(cves):
        places = study["per_cve"][cve]["mean_place"]
        right.plot([places["vulnrank"], places["random"]], [y, y], color=GRID, linewidth=2)
        for name in ("random", "cvss", "epss", "vulnrank"):
            right.plot(
                places[name], y, MARKERS[name], markersize=9, markeredgecolor=INK,
                markerfacecolor=BLUE if name == "vulnrank" else "white",
                label=NAMES[name] if y == 0 else None,
            )  # fmt: skip
    right.set_yticks(
        range(len(cves)), [f"{c}\n{study['per_cve'][c]['snapshots']} snapshots" for c in cves]
    )
    right.set_ylim(-0.6, len(cves) - 0.4)
    right.set_xscale("log")
    right.set_xlim(0.9, 150)
    right.set_xticks([1, 2, 5, 10, 20, 50, 100], ["1", "2", "5", "10", "20", "50", "100"])
    right.minorticks_off()
    right.legend(
        loc="upper center", bbox_to_anchor=(0.45, -0.16), ncols=4, frameon=False, fontsize=9
    )
    style(
        right,
        "Place in the list the day before CISA listed the flaw (post-hoc)",
        "mean place, log scale, 1 = fix first",
    )
    fig.tight_layout(w_pad=3)
    out = Path("docs/images/results.png")
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=150)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
