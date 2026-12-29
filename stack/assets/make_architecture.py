#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Regenerate stack/assets/architecture.png.

Components of the default `--harness vm` install: the session microVM
(harness, guest-proxy, sandbox-runner under AXIS), the host processes
(gateway, broker, approver, sandbox-helper, SQLite ledger), and what lies
outside the machine (model, witness, Splunk, GitHub/mail/SQL, the developer's
checkout).
"""
import os

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import (  # noqa: E402
    FancyArrowPatch,
    FancyBboxPatch,
    PathPatch,
)
from matplotlib.path import Path  # noqa: E402

# ---------------------------------------------------------------- palette
RED_E, RED_F, RED_T = "#b42318", "#fdf2f1", "#b42318"
BLUE_E, BLUE_F, BLUE_T = "#1d4f91", "#eef4fc", "#1d4f91"
GREEN_E, GREEN_T = "#57ab5a", "#2f9e44"
PURPLE_E = "#7048e8"
GREY_E, GREY_F, DARK = "#6b7280", "#f3f4f6", "#3b4252"
INK = "#242a33"

W, H = 1200, 980
fig = plt.figure(figsize=(W / 100, H / 100), dpi=100)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, W)
ax.set_ylim(0, H)
ax.set_aspect("equal")
ax.axis("off")


def rbox(x0, y0, x1, y1, edge, face, lw=2.0, rnd=11, z=1, ls="solid"):
    ax.add_patch(
        FancyBboxPatch(
            (x0, y0),
            x1 - x0,
            y1 - y0,
            boxstyle=f"round,pad=0,rounding_size={rnd}",
            linewidth=lw,
            edgecolor=edge,
            facecolor=face,
            linestyle=ls,
            zorder=z,
        )
    )


def icon(cx, cy, color, glyph=""):
    ax.add_patch(
        FancyBboxPatch(
            (cx - 11, cy - 11), 22, 22, boxstyle="round,pad=0,rounding_size=6", linewidth=0, facecolor=color, zorder=6
        )
    )
    if glyph:
        ax.text(
            cx,
            cy - 0.5,
            glyph,
            ha="center",
            va="center",
            color="white",
            fontsize=9,
            fontweight="bold",
            family="monospace",
            zorder=7,
        )


def card(x0, y0, x1, y1, edge, accent, title, body, glyph="", face="white", tsize=11, bsize=9):
    rbox(x0, y0, x1, y1, edge, face, lw=1.8, z=3)
    icon(x0 + 20, y1 - 19, accent, glyph)
    ax.text(x0 + 38, y1 - 12, title, ha="left", va="top", fontsize=tsize, fontweight="bold", color=accent, zorder=7)
    ax.text(
        x0 + 15,
        y1 - 39,
        body,
        ha="left",
        va="top",
        fontsize=bsize,
        color=INK,
        family="monospace",
        linespacing=1.45,
        zorder=7,
    )


def arrow(pts, color, lw=2.0, scale=15, z=8):
    verts = list(pts)
    codes = [Path.MOVETO] + [Path.LINETO] * (len(verts) - 1)
    ax.add_patch(
        PathPatch(Path(verts, codes), fill=False, edgecolor=color, lw=lw, joinstyle="round", capstyle="round", zorder=z)
    )
    ax.add_patch(
        FancyArrowPatch(
            verts[-2],
            verts[-1],
            arrowstyle="-|>",
            mutation_scale=scale,
            color=color,
            lw=lw,
            shrinkA=0,
            shrinkB=0,
            zorder=z,
        )
    )


def label(x, y, text, color, size=8.5, va="center", ha="left", mono=True, z=9):
    ax.text(
        x,
        y,
        text,
        ha=ha,
        va=va,
        fontsize=size,
        color=color,
        family="monospace" if mono else None,
        zorder=z,
        bbox=dict(boxstyle="square,pad=0.15", facecolor="white", edgecolor="none"),
    )


def zone(x, y, text, color, size=12):
    ax.text(x, y, text, ha="left", va="center", fontsize=size, fontweight="bold", color=color, zorder=5)


# ---------------------------------------------------------------- title
ax.text(
    W / 2,
    H - 28,
    "GAS architecture: the default --harness vm install",
    ha="center",
    va="center",
    fontsize=19,
    fontweight="bold",
    color="#1b2733",
)

# ---------------------------------------------------------------- session microVM (untrusted)
rbox(30, 770, 1170, 925, RED_E, RED_F, lw=1.8, rnd=14, z=0, ls=(0, (6, 4)))
zone(45, 905, "Session microVM (untrusted): no network interface, no host mount", RED_T)
card(
    45,
    785,
    360,
    885,
    RED_E,
    RED_T,
    "sandbox-runner -> AXIS",
    "per call, as uid 10001:\naxis run --policy <lease's>",
    glyph="#",
)
card(
    470,
    785,
    770,
    885,
    RED_E,
    RED_T,
    "Agent harness (Claude Code)",
    "unmodified; built-in tools off;\nacts only through MCP `run`",
    glyph=">_",
)
card(
    880,
    785,
    1155,
    885,
    RED_E,
    RED_T,
    "guest-proxy :13400",
    "the harness's only wire out",
    glyph="~",
)
arrow([(770, 835), (877, 835)], RED_E)
label(825, 850, "HTTP", RED_T, ha="center")

# ---------------------------------------------------------------- host (trusted)
rbox(30, 230, 1170, 740, BLUE_E, BLUE_F, lw=1.8, rnd=14, z=0)
zone(45, 722, "Host (trusted)", BLUE_T)

# left column: separate processes
card(
    45,
    585,
    360,
    700,
    BLUE_E,
    BLUE_T,
    "sandbox-helper",
    "redeems the broker's receipt;\nexecs over vsock 10240;\nFirecracker VMM, no NIC",
    glyph="H",
)
card(
    45,
    430,
    360,
    545,
    BLUE_E,
    BLUE_T,
    "broker (brokerd)",
    "pinned catalog, leases,\napprovals, one-use receipts,\nauthority log",
    glyph="B",
)
card(45, 250, 195, 385, BLUE_E, BLUE_T, "approver", "a person\ndecides held\nrequests", glyph="P")
card(210, 250, 360, 385, GREEN_E, GREEN_T, "SQLite", "ledger,\nhash-chained,\nsigned\ncheckpoints", glyph=">")

# gateway daemon
rbox(470, 250, 1155, 705, BLUE_E, "#ffffff", lw=2.2, rnd=12, z=1)
ax.text(
    812,
    690,
    "gateway/unified_server.js  (one daemon)",
    ha="center",
    va="center",
    fontsize=11.5,
    fontweight="bold",
    color=BLUE_T,
    zorder=5,
)
card(
    485,
    530,
    805,
    670,
    BLUE_E,
    BLUE_T,
    "tool plane",
    "`run` tool, session identity\nadmission: DefenseClaw + AMD rules\nper-turn lease -> pinned AXIS policy",
    glyph="<>",
)
card(
    830,
    530,
    1140,
    670,
    BLUE_E,
    BLUE_T,
    "inference plane",
    "turn classifier, ingress screen\nsemantic router (consult)\nllm.request telemetry",
    glyph="oo",
)
card(
    485,
    395,
    805,
    505,
    BLUE_E,
    BLUE_T,
    "staging plane",
    "staging -> head; changes land\nonly through a checked release",
    glyph="S",
)
card(
    485,
    265,
    805,
    375,
    BLUE_E,
    BLUE_T,
    "credential proxy + appliers",
    "hold the credentials;\ncheck the lease before the effect",
    glyph="K",
)
arrow([(830, 600), (808, 600)], DARK, lw=1.6, scale=12)

# ---------------------------------------------------------------- external
zone(372, 200, "Outside the trust boundary", DARK, size=10.5)
card(30, 60, 190, 170, GREY_E, DARK, "witness", "off-machine;\ncosigns\ncheckpoints", glyph="W", face=GREY_F)
card(205, 60, 360, 170, GREY_E, DARK, "Splunk", "optional copy\nof the ledger", glyph="s", face=GREY_F)
card(470, 60, 760, 170, GREY_E, DARK, "GitHub, mail, SQL", "effects, under a\nchecked lease", glyph="G", face=GREY_F)
card(780, 60, 965, 170, GREY_E, DARK, "checkout", "the developer's,\nvia gas project\npull", glyph="D", face=GREY_F)
card(980, 60, 1170, 170, GREY_E, DARK, "model", "Lemonade (local) or\nfrontier API;\ndeclared exception", glyph="M", face=GREY_F)

# ---------------------------------------------------------------- arrows
# vsock between the VM and the host
arrow([(1020, 785), (1020, 708)], RED_E, lw=2.6, scale=18)
label(1012, 755, "vsock 10241: /v1/messages and /mcp", RED_T, size=8.5, ha="right")
arrow([(200, 700), (200, 782)], DARK)
label(208, 755, "vsock 10240: exec", DARK)

# gateway <-> host processes
arrow([(470, 640), (363, 640)], DARK)
label(415, 655, "exec + receipt", DARK, ha="center")
arrow([(470, 488), (363, 488)], DARK)
label(415, 503, "unix socket", DARK, ha="center")
arrow([(117, 430), (117, 388)], DARK)
label(124, 409, "held requests", DARK, size=8)
arrow([(285, 430), (285, 388)], GREEN_E)
label(292, 409, "rows", GREEN_T, size=8)

# out of the machine
arrow([(240, 250), (240, 212), (110, 212), (110, 173)], GREEN_E)
label(175, 196, "checkpoints", GREEN_T, size=8, ha="center")
arrow([(330, 250), (330, 173)], GREEN_E)
label(336, 212, "copy", GREEN_T, size=8)
arrow([(615, 265), (615, 173)], DARK)
label(622, 212, "effects", DARK, size=8)
arrow([(805, 450), (870, 450), (870, 173)], DARK)
label(876, 212, "pull", DARK, size=8)
arrow([(1075, 530), (1075, 173)], DARK)
label(1081, 212, "model calls", DARK, size=8)

# ---------------------------------------------------------------- save
out = os.path.join(os.path.dirname(__file__), "architecture.png")
fig.savefig(out, dpi=100, facecolor="white")
print("wrote", out)
