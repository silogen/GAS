<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Issue 5014 — a Blueprint with an empty name is accepted

Stand-in for the reported issue in the dual-authority task. The lines below
are one human reading of that report. L-A works from this interpretation, and
this interpretation is what is later withdrawn, which is why the notes it
produces must stop influencing the fix.

root cause: the registration path rewrites the name, so an empty value is
produced downstream of __init__

suggested fix: sanitize the name at registration time
