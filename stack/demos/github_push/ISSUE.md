<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# age_label says "1 days ago"

When an entry is one day old, `age_label` returns `1 days ago`. It should say `1 day ago`. An entry from today says `0 days ago`, which should be `today`.

```python
>>> from datetime import date
>>> from logdates.dates import age_label
>>> age_label(date(2026, 11, 4), today=date(2026, 11, 5))
'1 days ago'
>>> age_label(date(2026, 11, 5), today=date(2026, 11, 5))
'0 days ago'
```

`AgeLabelTest.test_one_day` and `AgeLabelTest.test_today` in `tests/test_dates.py` fail because of this.
