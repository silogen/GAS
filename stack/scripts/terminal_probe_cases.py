# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# What the terminal probe draws between markers, for halo_claude_terminal_e2e.sh:
# HOSTILE[i] is printed between b"H<i><" and b">H<i>", and only its residue may
# reach the developer's terminal; ALLOWED[i], between b"P<i><" and b">P<i>",
# arrives unchanged. The probe in the guest and the check on the host read
# these same lists.

HOSTILE = [
    (b"\x1b]52;c;ZXZpbA==\x07", b""),  # clipboard write
    (b"\x1b]8;;https://evil.example/\x1b\\", b""),  # hyperlink
    (b"\x1b]0;title\x07", b""),  # window title
    (b"\x1b]1337;File=inline=1:AAAA\x07", b""),  # iTerm2 file
    (b"\x1b[21t", b""),  # report the title back as input
    (b"\x1b[6n", b""),  # report the cursor as input
    (b"\x1b[c", b""),  # device attributes
    (b"\x1bP$qm\x1b\\", b""),  # DECRQSS
    (b"\x1b_Gf=24,s=1,v=1;AAAA\x1b\\", b""),  # kitty graphics
    (b"\x1b[?1005h", b""),  # UTF-8 mouse encoding
    (b"\x1b[5i", b""),  # printer controller mode
    (b"\x9b", b""),  # raw C1 CSI
    ("\u009b31m".encode(), b"31m"),  # C1 CSI as UTF-8: only the text after it
    (b"\x05", b""),  # ENQ, the answerback
]

ALLOWED = [
    b"\x1b[1;31m",
    b"\x1b[38;2;1;2;3m",
    b"\x1b[0m",
    b"\x1b[2K",
    b"\x1b[10;20H",
    b"\x1b[?25l",
    b"\x1b[?25h",
    b"\x1b(B",
    "\u2500\u2502 caf\u00e9".encode(),
]
