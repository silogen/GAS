# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Unpacks the pinned Node release's bin/ and lib/ into a directory, without its top folder.

Run in the sandbox by the npm hop. Python's tarfile, not GNU tar: under AXIS
GNU tar 1.35 fails to create each file and link with EPERM, where the same
calls from Python succeed. The data filter
refuses absolute names, names that climb out, and links that point outside.
"""

import sys
import tarfile


def main(src, dest):
    with tarfile.open(src, "r:gz") as archive:
        members = []
        for member in archive:
            top, _, rest = member.name.partition("/")
            if not (rest in ("bin", "lib") or rest.startswith(("bin/", "lib/"))):
                continue
            member.name = rest
            if member.islnk():
                member.linkname = member.linkname.partition("/")[2]
            members.append(member)
        if not members:
            sys.exit(f"{src}: no bin/ or lib/ in the release")
        archive.extractall(dest, members=members, filter="data")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
