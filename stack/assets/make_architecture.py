#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Write stack/assets/architecture.svg.

Components of the default `--harness vm` install: the session microVM
(harness, guest-proxy, sandbox-runner under AXIS), the host services, each
under its own account (sandbox-helper, gateway, catalog, approver, broker and
its ledger, credential proxy and appliers), and what lies outside the machine
(witness, GitHub, mail and SQL destinations, the models, the developer's
checkout).

`--paper PATH` writes the figure without its title and step key, which a
caption carries instead.
"""
import os
import sys
from xml.sax.saxutils import escape

RED, RED_F = "#b42318", "#fdf2f1"
BLUE, BLUE_F = "#1d4f91", "#eef4fc"
GREEN, GREEN_F = "#2f7d3a", "#eef8f0"
GREY, GREY_F = "#6b7280", "#f3f4f6"
INK, MUTED, LINE = "#1b2733", "#3b4252", "#3b4252"
TURN = "#b45309"

TS, BS, LS = 15, 13.5, 12.5  # box title, box body, arrow label
W = 1200
DASH = "6 4"  # built, not yet routed by the gateway

out = []


def text(x, y, s, size=BS, color=INK, weight="normal", anchor="start"):
    out.append(
        f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{weight}" '
        f'text-anchor="{anchor}" xml:space="preserve">{escape(s)}</text>'
    )


def rect(x, y, w, h, edge, fill, rx=8, sw=1.4, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{edge}" stroke-width="{sw}"{d}/>')


def box(x, y, w, h, edge, title, lines=(), fill="#ffffff", tcolor=None):
    rect(x, y, w, h, edge, fill)
    text(x + 14, y + 24, title, TS, tcolor or edge, "bold")
    for i, s in enumerate(lines):
        text(x + 14, y + 45 + i * 18, s, BS, INK)


def arrow(pts, color=LINE, sw=1.6, marker="a", dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    p = " ".join(f"{x},{y}" for x, y in pts)
    out.append(f'<polyline points="{p}" fill="none" stroke="{color}" stroke-width="{sw}" stroke-linejoin="round"{d} marker-end="url(#{marker})"/>')


def label(x, y, s, color=MUTED, anchor="start", size=LS, bg=BLUE_F):
    w = len(s) * size * 0.52 + 6
    x0 = x - 3 if anchor == "start" else (x - w + 3 if anchor == "end" else x - w / 2)
    out.append(f'<rect x="{x0:.1f}" y="{y - size + 1}" width="{w:.1f}" height="{size + 4}" fill="{bg}"/>')
    text(x, y, s, size, color, anchor=anchor)


def badge(cx, cy, s, color=BLUE):
    if len(s) > 2:
        out.append(f'<rect x="{cx - 17}" y="{cy - 11}" width="34" height="22" rx="11" fill="{color}" stroke="#ffffff" stroke-width="2"/>')
    else:
        out.append(f'<circle cx="{cx}" cy="{cy}" r="11" fill="{color}" stroke="#ffffff" stroke-width="2"/>')
    text(cx, cy + 4.5, s, 12, "#ffffff", "bold", "middle")


def draw(paper):
    top = 0 if paper else 56
    Y = lambda y: y + top  # noqa: E731

    if not paper:
        text(W / 2, 38, "GAS Architecture", 26, INK, "bold", "middle")

    # session microVM (untrusted)
    rect(16, Y(4), W - 32, 130, RED, RED_F, rx=12, sw=1.6, dash="7 5")
    text(32, Y(26), "Session microVM (untrusted): no network interface, no host mount", 14, RED, "bold")
    box(40, Y(40), 300, 80, RED, "sandbox-runner + AXIS", ["runs each tool call under the", "lease's AXIS policy, as a separate user"])
    box(460, Y(40), 270, 80, RED, "Claude Code harness", ["Landlock + seccomp;", "its file and shell tools off"])
    box(900, Y(40), 260, 80, RED, "guest-proxy", ["the harness's only wire out"])
    arrow([(730, Y(80)), (900, Y(80))], RED, 2.4, "r")
    badge(815, Y(80), "1")

    # host (trusted)
    rect(16, Y(176), W - 32, 728, BLUE, BLUE_F, rx=12, sw=1.6)
    text(32, Y(198), "Host (trusted): each service under its own account", 14, BLUE, "bold")
    box(30, Y(212), W - 60, 62, BLUE, "sandbox-helper",
        ["Firecracker VMM, no NIC; terminates the VM's vsock; starts a call in the VM only after the broker redeems its receipt"])

    # VM <-> host
    arrow([(185, Y(212)), (185, Y(120))], LINE, 1.8)
    badge(168, Y(150), "8")
    label(196, Y(154), "vsock: exec", bg="#ffffff")
    arrow([(1030, Y(120)), (1030, Y(212))], RED, 2.4, "r")
    badge(1047, Y(150), "2")
    label(1018, Y(154), "vsock", RED, "end", bg="#ffffff")

    # left column: catalog, approver, broker, ledger
    box(66, Y(330), 124, 74, BLUE, "catalog", ["signed; caps", "each turn"])
    box(206, Y(330), 124, 74, BLUE, "approver", ["a person decides", "held requests"])
    box(66, Y(440), 264, 250, BLUE, "broker", [
        "per turn: mints a lease within",
        "the catalog row, with its AXIS",
        "policy digest",
        "",
        "per call: checks the lease,",
        "writes the ledger, returns",
        "a receipt",
        "",
        "per effect: checks it again",
    ])
    box(66, Y(740), 264, 84, GREEN, "SQLite ledger", ["hash-chained; only the broker", "writes it"], fill=GREEN_F, tcolor=GREEN)
    arrow([(128, Y(404)), (128, Y(440))], LINE, 1.8)
    badge(111, Y(421), "C", TURN)
    arrow([(268, Y(404)), (268, Y(440))], LINE, 1.8)
    label(278, Y(425), "decisions")

    # gateway and its planes
    rect(450, Y(330), W - 480, 400, BLUE, "#ffffff", sw=2)
    text(466, Y(352), "gateway", 16, BLUE, "bold")
    box(466, Y(396), 688, 104, BLUE, "tool plane", ["MCP and file tools", "admission (consults DefenseClaw)"])
    box(466, Y(540), 274, 76, BLUE, "inference plane", ["screens tool results; routes model", "calls, local or frontier"])
    box(466, Y(626), 214, 80, BLUE, "turn classifier", ["asks a local model which", "catalog rows the turn needs"])
    box(1010, Y(540), 144, 110, BLUE, "staging plane", ["staging -> head", "only by a checked", "release"])

    # helper <-> gateway
    arrow([(1030, Y(274)), (1030, Y(396))], RED, 2.4, "r")
    label(1018, Y(306), "unix socket", RED, "end")
    arrow([(560, Y(396)), (560, Y(274))], LINE, 1.8)
    badge(543, Y(302), "6")
    label(572, Y(306), "run this call (with receipt from 5)")

    # helper -> broker: redeem
    arrow([(46, Y(274)), (46, Y(600)), (66, Y(600))], LINE, 1.8)
    label(54, Y(296), "redeem receipt")
    badge(46, Y(470), "7")

    # tool plane -> approver: held requests
    arrow([(466, Y(416)), (396, Y(416)), (396, Y(363)), (330, Y(363))], LINE, 1.8)
    label(363, Y(355), "held", anchor="middle")

    # tool plane <-> broker
    arrow([(466, Y(452)), (330, Y(452))], LINE, 1.8)
    label(372, Y(444), "admit?", anchor="middle")
    badge(424, Y(452), "3")
    arrow([(330, Y(484)), (466, Y(484))], LINE, 1.8)
    label(372, Y(476), "receipt", anchor="middle")
    badge(424, Y(484), "5")

    # turn classifier -> broker: the turn's rows
    arrow([(466, Y(666)), (330, Y(666))], LINE, 1.8)
    label(372, Y(658), "propose", anchor="middle")
    badge(424, Y(666), "B", TURN)

    # broker -> ledger
    arrow([(198, Y(690)), (198, Y(740))], GREEN, 2.2, "g")
    badge(181, Y(715), "4")
    label(210, Y(719), "sole writer", GREEN)

    # tool plane -> effects, and each effect back to the broker
    box(780, Y(790), 150, 80, BLUE, "credential proxy", ["holds the", "credentials"])
    box(945, Y(790), 160, 80, BLUE, "appliers", ["file, mail, SQL;", "separate servers"])
    arrow([(850, Y(500)), (850, Y(790))], LINE, 1.8)
    label(860, Y(530), "ticket", bg="#ffffff")
    # dashed: the gateway routes no effect to the appliers yet
    arrow([(985, Y(500)), (985, Y(790))], LINE, 1.8, dash=DASH)
    label(995, Y(530), "apply", bg="#ffffff")
    badge(850, Y(610), "9a")
    badge(985, Y(610), "9b")
    arrow([(780, Y(830)), (760, Y(830)), (760, Y(518)), (330, Y(518))], LINE, 1.8)
    # the appliers' check joins it, hopping over the ticket arrow
    jy = Y(760)
    out.append(
        f'<path d="M 945 {Y(850)} H 938 V {jy} H 858 A 8 8 0 0 0 842 {jy} H 760" fill="none" '
        f'stroke="{LINE}" stroke-width="1.8" stroke-linejoin="round" stroke-dasharray="{DASH}"/>'
    )
    out.append(f'<circle cx="760" cy="{jy}" r="3.5" fill="{LINE}"/>')
    badge(760, Y(640), "10")
    label(372, Y(510), "check", anchor="middle")

    # out of the machine
    by = Y(944)
    box(66, by, 264, 80, GREY, "witness", ["off-machine; cosigns", "TPM-signed checkpoints"], fill=GREY_F, tcolor=MUTED)
    box(470, by, 135, 80, GREY, "Lemonade", ["local model"], fill=GREY_F, tcolor=MUTED)
    box(620, by, 130, 80, GREY, "frontier", ["API, opt-in"], fill=GREY_F, tcolor=MUTED)
    box(780, by, 150, 80, GREY, "GitHub", ["push, PRs"], fill=GREY_F, tcolor=MUTED)
    box(945, by, 140, 80, GREY, "mail, SQL", ["files, mail, DBs"], fill=GREY_F, tcolor=MUTED)
    box(1100, by, 84, 80, GREY, "checkout", ["your repo"], fill=GREY_F, tcolor=MUTED)

    arrow([(198, Y(824)), (198, by)], GREEN, 2.2, "g")
    label(210, Y(926), "TPM-signed checkpoints", GREEN, bg="#ffffff")
    arrow([(540, Y(706)), (540, by)], LINE, 1.8)
    badge(540, Y(800), "A", TURN)
    # the inference plane's model calls: one line, forked; each call takes one branch
    arrow([(715, Y(616)), (715, by)], LINE, 1.8)
    arrow([(715, Y(790)), (590, Y(790)), (590, by)], LINE, 1.8)
    out.append(f'<circle cx="715" cy="{Y(790)}" r="3.5" fill="{LINE}"/>')
    for i, s in enumerate(["one per call:", "the router picks", "(local by default)"]):
        label(598, Y(818 + i * 15), s, size=11.5)
    arrow([(855, Y(870)), (855, by)], LINE, 1.8)
    badge(838, Y(922), "11a")
    arrow([(1015, Y(870)), (1015, by)], LINE, 1.8, dash=DASH)
    badge(998, Y(922), "11b")
    label(1025, Y(926), "effects", bg="#ffffff")
    arrow([(1142, Y(650)), (1142, by)], LINE, 1.8)
    label(1132, Y(926), "pull", anchor="end", bg="#ffffff")

    end = by + 80
    if paper:
        return end + 12

    # legend
    ly = end + 34
    for x, color, sw, s in [(40, RED, 2.4, "untrusted bytes from the microVM"), (330, LINE, 1.8, "calls and checks"),
                            (520, GREEN, 2.2, "ledger checkpoints to the witness")]:
        out.append(f'<line x1="{x}" y1="{ly - 4}" x2="{x + 30}" y2="{ly - 4}" stroke="{color}" stroke-width="{sw}"/>')
        text(x + 38, ly, s, 12.5, MUTED)
    out.append(f'<line x1="790" y1="{ly - 4}" x2="820" y2="{ly - 4}" stroke="{LINE}" stroke-width="1.8" stroke-dasharray="{DASH}"/>')
    text(828, ly, "built; the gateway does not route effects there yet", 12.5, MUTED)
    ly += 24
    for x, edge, fill, dash, s in [(40, RED, RED_F, "4 3", "untrusted"), (170, BLUE, BLUE_F, None, "trusted host"),
                                   (330, GREY, GREY_F, None, "outside the trust boundary")]:
        d = f' stroke-dasharray="{dash}"' if dash else ""
        out.append(f'<rect x="{x}" y="{ly - 12}" width="30" height="13" rx="3" fill="{fill}" stroke="{edge}" stroke-width="1.3"{d}/>')
        text(x + 38, ly, s, 12.5, MUTED)

    # step key
    ky = ly + 38
    text(40, ky, "At the start of each turn", 13.5, TURN, "bold")
    for i, s in enumerate([
        "A  a local model picks the catalog rows the turn needs",
        "B  the turn classifier proposes those rows to the broker",
        "C  the broker mints the turn's lease, never wider than the catalog",
    ]):
        text(40, ky + 22 + i * 20, s, 12.5, INK)
    ky += 22 + 3 * 20 + 18
    text(40, ky, "For each tool call", 13.5, BLUE, "bold")
    for i, s in enumerate([
        "1  the harness calls a tool",
        "2  the call reaches the gateway, relayed unread by the helper",
        "3  the gateway asks the broker to admit it",
        "4  the broker checks the lease and writes the call to the ledger",
        "5  the broker returns a one-use receipt",
    ]):
        text(40, ky + 22 + i * 20, s, 12.5, INK)
    right = [
        ("then, for a command (no network, no credentials):", True),
        ("6  the gateway asks the helper to run it (with receipt from 5)", False),
        ("7  the helper redeems the receipt with the broker", False),
        ("8  only then the runner starts it under AXIS", False),
        ("or, for an effect outside the workspace (git push, file, mail, SQL), never run in the VM:", True),
        ("9a  a git push or pull request goes to the credential proxy", False),
        ("9b  a file, mail or SQL effect goes to an applier (not yet routed)", False),
        ("10  the credential proxy (9a) or the file applier (9b) asks the broker", False),
        ("      again before it acts; the mail and SQL appliers do not yet", False),
        ("11a / 11b  the effect is performed", False),
    ]
    for i, (s, head) in enumerate(right):
        text(580, ky + 22 + i * 20, s, 12.5, BLUE if head else INK, "bold" if head else "normal")
    text(40, ky + 22 + 6 * 20, "Not drawn: web and outside MCP tools, which the gateway calls itself.", 12.5, MUTED)
    return ky + 22 + len(right) * 20


def main():
    paper = None
    if len(sys.argv) == 3 and sys.argv[1] == "--paper":
        paper = sys.argv[2]
    h = draw(bool(paper))
    head = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{h}" viewBox="0 0 {W} {h}" '
        'font-family="Helvetica, Arial, sans-serif">\n'
        "  <!-- Copyright © Advanced Micro Devices, Inc., or its affiliates. SPDX-License-Identifier: MIT -->\n"
        "  <!-- Generated by stack/assets/make_architecture.py; edit that, not this. -->\n"
        "  <defs>\n"
    )
    for mid, color in [("a", LINE), ("r", RED), ("g", GREEN)]:
        head += (
            f'    <marker id="{mid}" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="9" markerHeight="9" '
            f'markerUnits="userSpaceOnUse" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{color}"/></marker>\n'
        )
    head += f'  </defs>\n  <rect width="{W}" height="{h}" fill="#ffffff"/>\n'
    svg = head + "\n".join("  " + s for s in out) + "\n</svg>\n"
    path = paper or os.path.join(os.path.dirname(os.path.abspath(__file__)), "architecture.svg")
    with open(path, "w", encoding="utf-8") as f:
        f.write(svg)
    print("wrote", path)


if __name__ == "__main__":
    main()
