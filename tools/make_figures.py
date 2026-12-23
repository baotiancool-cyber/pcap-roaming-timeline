#!/usr/bin/env python3
"""Generate the two portfolio figures for roam_timeline.

    <venv>/python tools/make_figures.py

Produces:
    figures/roam-timeline.png   timeline / waterfall of the roams in the capture
    figures/terminal-output.png a real terminal rendering of the tool's output

This helper needs matplotlib. The deliverable itself (roam_timeline.py) does
not — figures are for a report or a portfolio entry, not part of the tool.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle, FancyBboxPatch, Circle

HERE = Path(__file__).resolve().parent.parent
OUT = HERE / "figures"

# palette
INK = "#1a1a1a"
MUTED = "#6b7280"
ASSOC = "#1f3b73"
GAP = "#c0392b"
GAP_SOFT = "#e8b4ae"
EV_BTM = "#d97706"
EV_11K = "#059669"
EV_DIS = "#7c3aed"

TERM_BG = "#1e1e1e"
TERM_BAR = "#323233"
TERM_FG = "#d4d4d4"
TERM_DIM = "#8b8b8b"
TERM_GREEN = "#4ec9b0"
TERM_BLUE = "#9cdcfe"
TERM_RED = "#f07178"
TERM_YEL = "#e6c07b"


def collect(pcap: Path) -> dict:
    """Run the tool and return its JSON model."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        jp = tf.name
    subprocess.run(
        [sys.executable, str(HERE / "roam_timeline.py"), str(pcap), "--json", jp],
        check=True, capture_output=True,
    )
    return json.loads(Path(jp).read_text())


def segments(events: list[dict], last_ts: float) -> list[dict]:
    """Association intervals per AP, rebuilt from the event stream."""
    segs, cur = [], None
    for e in events:
        k = e["kind"]
        if k == "assoc":
            if cur:
                cur["t1"] = e["ts"]          # no leave frame: runs into the next assoc
                segs.append(cur)
            cur = {"ap": e["ap"], "t0": e["ts"], "t1": None}
        elif k in ("deauth", "disassoc") and cur and e["ap"] == cur["ap"] and cur["t1"] is None:
            cur["t1"] = e["ts"]
    if cur:
        cur["t1"] = last_ts
        segs.append(cur)
    return segs


def fig_timeline(model: dict, out: Path) -> None:
    sta, s = next(iter(model["stations"].items()))
    ev, roams = s["events"], s["roams"]
    t0 = ev[0]["ts"]
    last_ts = ev[-1]["ts"]

    aps = []
    for r in roams:
        for a in (r["from_ap"], r["to_ap"]):
            if a not in aps:
                aps.append(a)
    ypos = {a: len(aps) - 1 - i for i, a in enumerate(aps)}   # first AP on top
    segs = segments(ev, last_ts)

    top_row = len(aps) - 0.25
    label_y = top_row + 0.46

    fig, ax = plt.subplots(figsize=(12.6, 5.0), dpi=170)
    fig.subplots_adjust(left=0.135, right=0.982, top=0.835, bottom=0.155)

    # --- association intervals
    for sg in segs:
        y = ypos[sg["ap"]]
        ax.plot([sg["t0"] - t0, sg["t1"] - t0], [y, y], lw=11, color=ASSOC,
                solid_capstyle="butt", zorder=3)

    # --- outage windows, handoffs, labels
    for r in roams:
        yf, yt = ypos[r["from_ap"]], ypos[r["to_ap"]]
        lv = (r["leave_ts"] or r["arrive_ts"]) - t0
        ar = r["arrive_ts"] - t0
        ax.axvspan(lv, ar, color=GAP, alpha=0.13, zorder=1, lw=0)
        ax.annotate("", xy=(ar, yt), xytext=(lv, yf),
                    arrowprops=dict(arrowstyle="-|>", color=GAP, lw=1.8,
                                    ls=(0, (4, 2)), shrinkA=2, shrinkB=2,
                                    mutation_scale=15), zorder=4)
        gap_txt = "unknown" if r["gap_ms"] is None else f"{r['gap_ms']:.0f} ms"
        if r["gap_lower_bound"]:
            gap_txt = "≥" + gap_txt
        ax.text((lv + ar) / 2, label_y, f"{gap_txt}  ·  {r['trigger']}",
                ha="center", va="bottom", fontsize=11.5, color=GAP,
                fontweight="bold", zorder=6)

    # --- management frames on the timeline
    style = {"btm-req": (EV_BTM, "o", "BTM request"),
             "rrm-req": (EV_11K, "s", "11k measurement request"),
             "disassoc": (EV_DIS, "^", "disassociation"),
             "deauth": (EV_DIS, "v", "deauthentication")}
    seen = set()
    for e in ev:
        if e["kind"] not in style:
            continue
        c, m, lab = style[e["kind"]]
        ax.plot(e["ts"] - t0, ypos[e["ap"]] + 0.31, marker=m, ms=7.5, color=c,
                zorder=7, label=lab if lab not in seen else None)
        seen.add(lab)

    # --- axes cosmetics
    ax.set_xlim(-0.12, last_ts - t0 + 0.12)
    ax.set_ylim(-0.55, top_row + 0.85)
    ax.set_yticks([ypos[a] for a in aps])
    ax.set_yticklabels(aps, fontfamily="DejaVu Sans Mono", fontsize=10.5)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", labelsize=10, colors=INK)
    ax.set_xlabel("time since first frame (s)", fontsize=10.5, color=INK, labelpad=6)
    ax.set_ylabel("access point (BSSID)", fontsize=10, color=MUTED, labelpad=10)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color("#d1d5db")
    ax.grid(axis="x", color="#e5e7eb", lw=0.8, zorder=0)
    ax.set_axisbelow(True)

    ax.text(0, 1.115, "802.11 roaming timeline — three roams, three different triggers",
            transform=ax.transAxes, fontsize=15.5, color=INK, va="bottom",
            fontweight="bold")
    ax.text(0, 1.045, f"station {sta}  ·  synthetic capture (tools/make_sample.py)  ·  "
                      "real tool output, fabricated frames",
            transform=ax.transAxes, fontsize=9.5, color=MUTED, va="bottom")

    ax.legend(loc="lower left", bbox_to_anchor=(0.0, -0.215), ncol=4, frameon=False,
              fontsize=9.5, handletextpad=0.35, columnspacing=1.8)

    fig.savefig(out, facecolor="white")
    plt.close(fig)


def fig_terminal(txt: Path, out: Path) -> None:
    lines = txt.read_text().rstrip("\n").split("\n")
    cmd = "python3 roam_timeline.py sample/roam-sample.pcap"
    all_lines = [("$ " + cmd, "cmd")] + [(ln, "out") for ln in lines]

    n = len(all_lines)
    char_w = 0.098                     # inches per char at fontsize 8.6 mono
    width_in = max(len(ln) for ln, _ in all_lines) * char_w + 1.4
    line_h = 0.163
    height_in = n * line_h + 1.05

    fig = plt.figure(figsize=(width_in, height_in), dpi=160)
    fig.patch.set_facecolor(TERM_BG)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

    bar_h = 0.30 / height_in
    ax.add_patch(Rectangle((0, 1 - bar_h), 1, bar_h, facecolor=TERM_BAR, zorder=1))
    for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        ax.add_patch(Circle((0.022 + i * 0.021, 1 - bar_h / 2.1),
                            radius=0.0042 * (width_in / 9), facecolor=c, zorder=2))
    ax.text(0.5, 1 - bar_h / 2.1, "bash  —  120×40",
            ha="center", va="center", fontsize=8.5, color=TERM_DIM, zorder=2)

    x = 0.055 * 9 / width_in
    y = 1 - bar_h - 0.035
    # command line
    ax.text(x, y, "$ ", fontfamily="DejaVu Sans Mono", fontsize=8.6, color=TERM_GREEN, va="top")
    ax.text(x + len("$ ") * char_w / width_in, y, cmd,
            fontfamily="DejaVu Sans Mono", fontsize=8.6, color=TERM_FG, va="top")
    y -= line_h / height_in

    for ln in lines:
        col = TERM_FG
        if "←" in ln:
            col = TERM_RED
        elif ln.strip().startswith("gap"):
            col = TERM_YEL
        elif ln.startswith("STA "):
            col = TERM_FG
        elif "SUMMARY" in ln or ln.startswith("roams:"):
            col = TERM_GREEN
        ax.text(x, y, ln, fontfamily="DejaVu Sans Mono", fontsize=8.6,
                color=col, va="top")
        y -= line_h / height_in

    fig.savefig(out, facecolor=TERM_BG)
    plt.close(fig)


def main() -> int:
    OUT.mkdir(exist_ok=True)
    pcap = HERE / "sample" / "roam-sample.pcap"
    model = collect(pcap)
    fig_timeline(model, OUT / "roam-timeline.png")
    fig_terminal(HERE / "SAMPLE-OUTPUT.txt", OUT / "terminal-output.png")
    for p in sorted(OUT.glob("*.png")):
        print(f"{p}  {p.stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
