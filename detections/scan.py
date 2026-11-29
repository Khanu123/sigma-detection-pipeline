"""Run every rule over a log file and print the alerts.

    python -m detections.scan data/case02_runkey_empire.zip
    python -m detections.scan my-sysmon-export.jsonl

Accepts OTRF-style .zip recordings or JSON-lines files (one event per line,
Sysmon/Security field names).
"""

from __future__ import annotations

import sys
from pathlib import Path

from .data import load_jsonl, load_zip
from .engine import load_rules

LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    path = Path(argv[0])
    events = load_zip(path) if path.suffix == ".zip" else load_jsonl(path)
    rules = load_rules()
    alerts = [(r, e) for e in events for r in rules if r.matches(e)]
    alerts.sort(key=lambda a: LEVEL_ORDER.get(str(a[0].rule.level.name).lower(), 9))
    print(f"{len(events)} events, {len(rules)} rules, {len(alerts)} alerts\n")
    for rule, e in alerts:
        what = e.get("CommandLine") or e.get("TargetObject") or e.get("TaskName") or e.get("ObjectName") or e.get("TargetImage") or ""
        print(f"[{rule.rule.level.name.upper():8}] {rule.title}")
        print(f"           host={e.get('Hostname')} time={e.get('UtcTime') or e.get('@timestamp')}")
        print(f"           {str(what)[:150]}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
