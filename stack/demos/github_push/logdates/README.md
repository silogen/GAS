<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# logdates

Dates read out of log lines, and how old they are.

```python
>>> from datetime import date
>>> from logdates import parse_date, age_label
>>> parse_date("5 Nov 2026")
datetime.datetime(2026, 11, 5, 0, 0)
>>> age_label(date(2026, 11, 2), today=date(2026, 11, 5))
'3 days ago'
```

## Tests

```
python3 -m unittest discover -s tests -v
```

## Dependencies

`requirements.lock` is the approved set, pinned by hash.
