#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Regenerate stack/assets/architecture.png.

Components of the default `--harness vm` install: the session microVM
(harness, guest-proxy, sandbox-runner under AXIS), the host services, each
under its own account (sandbox-helper, gateway, broker with its ledger,
approver, credential proxy and appliers), and what lies outside the machine
(witness, GitHub, mail and SQL destinations, the developer's checkout, the
model).
"""
import os

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import (  # noqa: E402
    FancyArrowPatch,
    FancyBboxPatch,
    PathPatch,
)
from matplotlib.path import Path  # noqa: E402

# ---------------------------------------------------------------- palette
RED_E, RED_F, RED_T = "#b42318", "#fdf2f1", "#b42318"
BLUE_E, BLUE_F, BLUE_T = "#1d4f91", "#eef4fc", "#1d4f91"
GREEN_E, GREEN_F, GREEN_T = "#2f9e44", "#eef8f0", "#2f7d3a"
GREY_E, GREY_F, DARK = "#6b7280", "#f3f4f6", "#3b4252"
INK = "#1f2530"
TURN = "#b45309"

TSIZE, BSIZE, LSIZE = 14.5, 12.5, 12

W, H, FOOT = 1300, 1205, 280
fig = plt.figure(figsize=(W / 100, (H + FOOT) / 100), dpi=100)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, W)
ax.set_ylim(-FOOT, H)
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


def card(x0, y0, x1, y1, edge, title, body, tcolor=None, face="white", z=3):
    rbox(x0, y0, x1, y1, edge, face, lw=1.8, z=z)
    ax.text(x0 + 14, y1 - 12, title, ha="left", va="top", fontsize=TSIZE, fontweight="bold", color=tcolor or edge, zorder=z + 1)
    if body:
        ax.text(x0 + 14, y1 - 38, body, ha="left", va="top", fontsize=BSIZE, color=INK, linespacing=1.35, zorder=z + 1)


def arrow(pts, color, lw=2.0, scale=16, z=8):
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


def label(x, y, text, color, ha="left", size=LSIZE):
    ax.text(
        x,
        y,
        text,
        ha=ha,
        va="center",
        fontsize=size,
        color=color,
        zorder=9,
        bbox=dict(boxstyle="square,pad=0.15", facecolor="white", edgecolor="none"),
    )


def step(x, y, n, color=BLUE_E):
    ax.add_patch(plt.Circle((x, y), 13, facecolor=color, edgecolor="white", lw=1.5, zorder=10))
    ax.text(x, y - 0.5, str(n), ha="center", va="center", fontsize=11, fontweight="bold", color="white", zorder=11)


def zone(x, y, text, color, size=13):
    ax.text(x, y, text, ha="left", va="center", fontsize=size, fontweight="bold", color=color, zorder=5)


# ---------------------------------------------------------------- title
ax.text(W / 2, H - 34, "GAS Architecture", ha="center", va="center",
        fontsize=30, fontweight="bold", color="#1b2733")

# ---------------------------------------------------------------- session microVM (untrusted)
rbox(30, 990, 1270, 1135, RED_E, RED_F, lw=1.8, rnd=14, z=0, ls=(0, (6, 4)))
zone(45, 1118, "Session microVM (untrusted): no network interface, no host mount", RED_T)
card(45, 1000, 385, 1098, RED_E, "sandbox-runner + AXIS", "runs each tool call under the\nlease's AXIS policy, as its own user")
card(440, 1000, 790, 1098, RED_E, "Claude Code harness", "Landlock + seccomp;\nbuilt-in tools off")
card(980, 1000, 1255, 1098, RED_E, "guest-proxy", "the harness's only\nwire out")
arrow([(790, 1049), (977, 1049)], RED_E)

# ---------------------------------------------------------------- host (trusted)
rbox(30, 200, 1270, 930, BLUE_E, BLUE_F, lw=1.8, rnd=14, z=0)
zone(230, 913, "Host (trusted): one account and one socket per service", BLUE_T)

card(45, 790, 1255, 890, BLUE_E, "sandbox-helper",
     "Firecracker VMM, no NIC; terminates both vsock ports;\n"
     "starts a call in the VM only after the broker redeems its receipt")

# left column
card(70, 620, 215, 738, BLUE_E, "catalog", "signed; limits\nwhat a turn\nmay do")
card(235, 620, 380, 738, BLUE_E, "approver", "a person\ndecides\nheld turns")
card(70, 350, 380, 555, BLUE_E, "broker",
     "each turn: mints a lease with the\nrow's limits + AXIS policy digest\n\n"
     "each call: is the lease live and\nthe call allowed? If so, writes\nthe ledger, returns a receipt")
card(70, 220, 380, 315, GREEN_E, "SQLite ledger", "hash-chained;\nonly the broker writes it", tcolor=GREEN_T, face=GREEN_F)

# gateway daemon
rbox(470, 410, 1255, 730, BLUE_E, "white", lw=2.2, rnd=12, z=1)
ax.text(862, 712, "gateway", ha="center", va="center", fontsize=14, fontweight="bold", color=BLUE_T, zorder=5)
card(485, 560, 800, 690, BLUE_E, "tool plane", "MCP tools; admission\n(consults DefenseClaw)")
card(840, 560, 1240, 690, BLUE_E, "inference plane", "sees each new user turn; screens\ntool results; routes model calls")
card(485, 425, 800, 535, BLUE_E, "turn classifier", "asks the local model which\ncatalog rows the turn needs")
card(955, 425, 1240, 535, BLUE_E, "staging plane", "staging -> head only by\na checked release")
arrow([(840, 600), (820, 600), (820, 515), (803, 515)], DARK, lw=1.6, scale=13)

rbox(458, 212, 885, 385, BLUE_E, BLUE_F, lw=1.2, rnd=10, z=2, ls=(0, (4, 3)))
card(472, 225, 690, 350, BLUE_E, "credential proxy", "holds the\ncredentials")
card(705, 225, 873, 350, BLUE_E, "appliers", "file, mail, SQL;\nseparate servers")

# ---------------------------------------------------------------- outside
card(70, 56, 380, 150, GREY_E, "witness", "off-machine; cosigns\nTPM-attested checkpoints", tcolor=DARK, face=GREY_F)
card(440, 56, 600, 150, GREY_E, "GitHub", "push, PRs", tcolor=DARK, face=GREY_F)
card(612, 56, 830, 150, GREY_E, "mail, SQL", "files, mail, DBs", tcolor=DARK, face=GREY_F)
card(1149, 56, 1272, 150, GREY_E, "checkout", "your repo", tcolor=DARK, face=GREY_F)
card(842, 56, 1012, 150, GREY_E, "Lemonade", "local model", tcolor=DARK, face=GREY_F)
card(1022, 56, 1141, 150, GREY_E, "frontier", "API, opt-in", tcolor=DARK, face=GREY_F)

# ---------------------------------------------------------------- arrows
# untrusted bytes: harness traffic in, exec out
arrow([(1200, 1000), (1200, 893)], RED_E, lw=2.8, scale=19)
label(1180, 958, "vsock", RED_T, ha="right")
# the helper only copies these bytes (sandbox-helper/src/harness_forward.rs)
ax.add_line(Line2D([1200, 1200], [890, 790], color=RED_E, lw=2.8, linestyle=(0, (2, 1.5)), zorder=8))
arrow([(1200, 790), (1200, 733)], RED_E, lw=2.8, scale=19)
label(1180, 762, "unix socket", RED_T, ha="right")
arrow([(200, 890), (200, 997)], DARK)
label(208, 958, "vsock: exec", DARK)
arrow([(640, 730), (640, 787)], DARK)
label(648, 760, "run this call (with receipt from 5)", DARK)

# checks with the broker
arrow([(52, 790), (52, 440), (67, 440)], DARK)
label(60, 768, "redeem receipt", DARK)
arrow([(142, 620), (142, 558)], DARK)
arrow([(307, 620), (307, 558)], DARK)
label(299, 588, "decisions", DARK, ha="right")
arrow([(470, 680), (383, 680)], DARK)
label(426, 697, "held turns", DARK, ha="center")
arrow([(485, 530), (383, 530)], DARK)
label(426, 553, "propose", DARK, ha="center")
arrow([(470, 480), (383, 480)], DARK)
label(426, 503, "admit?", DARK, ha="center")
arrow([(380, 430), (467, 430)], DARK)
label(426, 453, "receipt", DARK, ha="center")
arrow([(460, 330), (430, 330), (430, 385), (383, 385)], DARK)
label(422, 326, "check", DARK, ha="right")
arrow([(565, 410), (565, 353)], DARK)
label(573, 395, "ticket", DARK)
arrow([(765, 410), (765, 353)], DARK)
label(773, 395, "apply", DARK)

# out of the machine
arrow([(225, 350), (225, 318)], GREEN_E, lw=2.4)
label(233, 334, "sole writer", GREEN_T)
arrow([(225, 220), (225, 153)], GREEN_E, lw=2.4)
label(233, 186, "signed, attested checkpoints", GREEN_T)
arrow([(557, 225), (557, 153)], DARK)
arrow([(762, 225), (762, 153)], DARK)
label(770, 186, "effects", DARK)
arrow([(1205, 425), (1205, 153)], DARK)
label(1197, 186, "pull", DARK, ha="right")
arrow([(800, 470), (895, 470), (895, 153)], DARK)
arrow([(930, 560), (930, 178), (975, 178), (975, 153)], DARK)
arrow([(975, 178), (1080, 178), (1080, 153)], DARK)
label(940, 290, "router: local\nor frontier", DARK)

# ---------------------------------------------------------------- one tool call, in order
for x, y, n in [
    (883, 1049, 1),
    (1200, 945, 2),
    (426, 480, 3),
    (205, 334, 4),
    (422, 430, 5),
    (618, 760, 6),
    (52, 680, 7),
    (178, 958, 8),
    (430, 357, 9),
    (530, 190, 10),
]:
    step(x, y, n)
for x, y, n in [(860, 470, "A"), (426, 530, "B"), (120, 588, "C")]:
    step(x, y, n, TURN)


def key(y, x, s):
    ax.text(x, y - 16, s, ha="left", va="center", fontsize=LSIZE, color=INK, zorder=9)


def heading(y, s, color):
    ax.text(45, y - 16, s, ha="left", va="center", fontsize=LSIZE + 1, fontweight="bold", color=color, zorder=9)


heading(-20, "At the start of each turn", TURN)
key(-44, 45, "A  a local model picks the catalog rows the turn needs")
key(-68, 45, "B  the gateway proposes those rows to the broker")
key(-92, 45, "C  the broker mints the turn's lease, never wider than the catalog")
heading(-126, "For each tool call", BLUE_T)
steps = [
    "1  the harness calls a tool",
    "2  the call reaches the gateway, relayed unread by the helper",
    "3  the gateway asks the broker to admit it",
    "4  the broker checks the lease and writes the call to the ledger",
    "5  the broker returns a one-use receipt",
    "6  the gateway asks the helper to run it (with receipt from 5)",
    "7  the helper redeems the receipt with the broker",
    "8  only then the runner starts it under AXIS",
    "9  a git or file effect asks the broker again",
    "10  the effect leaves the host",
]
for i, s in enumerate(steps):
    key(-150 - (i % 5) * 24, 45 + (i // 5) * 620, s)

# ---------------------------------------------------------------- legend
LY1, LY2 = 32, 8
for x, color, lw, text in [
    (45, RED_E, 2.8, "untrusted bytes from the microVM"),
    (420, DARK, 2.0, "calls and checks"),
    (700, GREEN_E, 2.4, "ledger checkpoints to the witness"),
]:
    ax.add_line(Line2D([x, x + 34], [LY1, LY1], color=color, lw=lw, zorder=9))
    ax.text(x + 42, LY1, text, ha="left", va="center", fontsize=LSIZE, color=INK, zorder=9)
for x, edge, face, ls, text in [
    (45, RED_E, RED_F, (0, (4, 3)), "untrusted"),
    (230, BLUE_E, BLUE_F, "solid", "trusted host"),
    (420, GREY_E, GREY_F, "solid", "outside the trust boundary"),
]:
    rbox(x, LY2 - 7, x + 34, LY2 + 7, edge, face, lw=1.4, rnd=3, z=9, ls=ls)
    ax.text(x + 42, LY2, text, ha="left", va="center", fontsize=LSIZE, color=INK, zorder=9)

# ---------------------------------------------------------------- save
out = os.path.join(os.path.dirname(__file__), "architecture.png")
fig.savefig(out, dpi=100, facecolor="white")
print("wrote", out)
