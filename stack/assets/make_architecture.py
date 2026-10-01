#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Regenerate stack/assets/architecture.png.

Unified-gateway diagram: one daemon (gateway/unified_server.js) owns both the
inference plane and the tool/audit plane, hands each turn's classified envelope
to the tool plane over an in-memory seam, and writes both planes' events to one
shared SQLite audit ledger drawn outside the daemon.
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
BLUE_E, BLUE_F, BLUE_T = "#4a90d9", "#eaf2fc", "#1f6fd4"
GREEN_E, GREEN_F, GREEN_T = "#57ab5a", "#eaf7ee", "#2f9e44"
ORANGE_E, ORANGE_F = "#e8823a", "#fdf0e6"
PURPLE_E, PURPLE_F = "#7048e8", "#f0ebfb"
BANNER_E, BANNER_F = "#e8823a", "#fdf3e3"
GREY_E, DARK = "#8a94a6", "#3b4252"
AUDIT, INK = "#5aa02c", "#242a33"

W, H = 1100, 910
fig = plt.figure(figsize=(W / 100, H / 100), dpi=100)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, W)
ax.set_ylim(0, H)
ax.set_aspect("equal")
ax.axis("off")


def rbox(x0, y0, x1, y1, edge, face, lw=2.0, rnd=11, z=1):
    ax.add_patch(
        FancyBboxPatch(
            (x0, y0),
            x1 - x0,
            y1 - y0,
            boxstyle=f"round,pad=0,rounding_size={rnd}",
            linewidth=lw,
            edgecolor=edge,
            facecolor=face,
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
    rbox(x0, y0, x1, y1, edge, face, lw=2.0, z=3)
    icon(x0 + 20, y1 - 19, accent, glyph)
    ax.text(x0 + 38, y1 - 13, title, ha="left", va="top", fontsize=tsize, fontweight="bold", color=accent, zorder=7)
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


def arrow(pts, color, lw=2.2, scale=16, z=8):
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


def label(x, y, text, color, size=8.5, va="bottom", ha="center", mono=True, z=9):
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
    )


# ---------------------------------------------------------------- title
ax.text(
    W / 2,
    H - 30,
    "Deskside Secure Agent Gateway: One Unified Daemon",
    ha="center",
    va="center",
    fontsize=20,
    fontweight="bold",
    color="#1b2733",
)

# ---------------------------------------------------------------- agent harness
card(400, 790, 700, 842, GREY_E, DARK, "Agent Harness (Claude Code)", "", glyph=">_", face="#f4f6fa")

LC, RC = 290, 810  # left / right plane centre x
PTOP, PBOT = 700, 305
arrow([(550, 790), (550, 768), (LC, 768), (LC, PTOP + 3)], GREY_E, lw=2.4, scale=18)
arrow([(550, 768), (RC, 768), (RC, PTOP + 3)], GREY_E, lw=2.4, scale=18)
label(LC - 6, 773, "ANTHROPIC_BASE_URL", DARK, ha="right")
label(RC + 6, 773, "--mcp-config gateway/mcp.json", DARK, ha="left")

# ---------------------------------------------------------------- unified daemon
rbox(30, 270, 1070, 745, DARK, "#fafbfc", lw=2.4, rnd=16, z=0)
ax.text(
    W / 2,
    728,
    "gateway/unified_server.js  -  127.0.0.1:13400",
    ha="center",
    va="center",
    fontsize=11.5,
    fontweight="bold",
    color=DARK,
)

# ---------------------------------------------------------------- planes
rbox(55, PBOT, 525, PTOP, BLUE_E, BLUE_F, lw=2.2, rnd=14, z=1)
rbox(575, PBOT, 1045, PTOP, GREEN_E, GREEN_F, lw=2.2, rnd=14, z=1)

ax.text(LC, PTOP - 14, "inference plane", ha="center", va="top", fontsize=15, fontweight="bold", color=BLUE_T)
label(LC, PTOP - 37, "POST /v1/messages  (HTTP)", BLUE_T, size=9, va="top")

ax.text(RC, PTOP - 14, "tool / audit plane", ha="center", va="top", fontsize=15, fontweight="bold", color=GREEN_T)
label(RC, PTOP - 37, "POST /mcp  (MCP-over-HTTP, bearer token)", GREEN_T, size=9, va="top")

# ---- inference plane
IX0, IX1 = 75, 455
ICX = (IX0 + IX1) / 2
card(
    IX0,
    510,
    IX1,
    640,
    BLUE_E,
    BLUE_T,
    "gateway/inference_plane",
    "transparent telemetry proxy\n"
    "turn classifier (keyword/JEV/LAYA)\n"
    "semantic router (consult, fail-open)\n"
    "GPU + llm.request telemetry",
    glyph="oo",
)

arrow([(ICX, 510), (ICX, 490), (160, 490), (160, 452)], BLUE_E, lw=2.0, scale=14)
arrow([(ICX, 490), (357, 490), (357, 452)], BLUE_E, lw=2.0, scale=14)
label(113, 486, "local", BLUE_T, size=8, va="top")
ax.text(412, 486, "frontier tier", ha="center", va="top", fontsize=8.5, color=BLUE_T)

card(75, 340, 245, 450, BLUE_E, BLUE_T, "Lemonade", "local GGUF model\nfree", glyph="L")
card(260, 340, 455, 450, BLUE_E, BLUE_T, "Frontier API", "paid, opt-in\nno key -> local", glyph="A")

# ---- tool / audit plane
TX0, TX1 = 645, 1025
TCX = (TX0 + TX1) / 2
card(
    TX0,
    510,
    TX1,
    640,
    GREEN_E,
    GREEN_T,
    "gateway/tool_plane",
    "`run` tool + session identity\n"
    "broker: work-root + per-turn lease\n"
    "envelope -> pinned AXIS policy\n"
    "(fail-closed -> ReadOnly)",
    glyph="<>",
)

arrow([(TCX, 510), (TCX, 452)], GREEN_E, lw=2.0, scale=14)

card(
    TCX - 145,
    340,
    TCX + 145,
    450,
    PURPLE_E,
    PURPLE_E,
    "AXIS sandbox",
    "seccomp + landlock + netns\n(sole enforcement layer)\nReadOnly|ExecLocal|WriteCap",
    glyph="#",
    face=PURPLE_F,
)

# ---- in-memory per-turn envelope seam (straddles both planes)
arrow([(IX1, 560), (TX0, 560)], ORANGE_E, lw=2.4, scale=18, z=8)
rbox(470, 576, 630, 624, ORANGE_E, ORANGE_F, lw=1.8, rnd=10, z=8)
ax.text(
    550,
    600,
    "per-turn envelope\n(in-memory seam)",
    ha="center",
    va="center",
    fontsize=8.5,
    color="#8a4a12",
    fontweight="bold",
    linespacing=1.3,
    zorder=9,
)

# ------------------------------------------------- SQLite audit ledger (shared, outside the daemon)
SX0, SY0, SX1, SY1 = 410, 150, 690, 225
SYM = (SY0 + SY1) / 2
card(SX0, SY0, SX1, SY1, AUDIT, AUDIT, "SQLite audit DB", "audit.db  +  wallet (local)", glyph=">", face="#f3f8ee")
ax.text(
    (SX0 + SX1) / 2,
    SY0 - 11,
    "one ledger, one identity.session for both planes",
    ha="center",
    va="center",
    fontsize=8.5,
    style="italic",
    color=AUDIT,
)

arrow([(IX0, 575), (42, 575), (42, SYM), (SX0, SYM)], AUDIT, lw=2.4, scale=18)
arrow([(TX1, 575), (1058, 575), (1058, SYM), (SX1, SYM)], AUDIT, lw=2.4, scale=18)
label(226, SYM + 8, "llm.request / llm.turn_classified", AUDIT, size=9)
label(874, SYM + 8, "axis.toolcall / lease events", AUDIT, size=9)

# ---------------------------------------------------------------- banner
rbox(70, 40, 1030, 100, BANNER_E, BANNER_F, lw=2.0, rnd=12, z=1)
icon(104, 70, ORANGE_E, "!")
ax.text(
    128,
    70,
    "one daemon, one session, one ledger;  every tool call runs under AXIS at its turn's envelope",
    ha="left",
    va="center",
    fontsize=11.5,
    color="#5b4636",
)

# ---------------------------------------------------------------- save
out = os.path.join(os.path.dirname(__file__), "architecture.png")
fig.savefig(out, dpi=100, facecolor="white")
print("wrote", out)
