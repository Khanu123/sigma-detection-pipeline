"""The evaluator must follow Sigma semantics, or the rule tests mean nothing."""

import textwrap
from pathlib import Path

import yaml

from detections.engine import compile_rule


def _rule(tmp_path: Path, detection: str):
    rule = {
        "title": "t",
        "id": "9d0c1d2e-0000-4000-8000-000000000001",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": yaml.safe_load(textwrap.dedent(detection)),
    }
    p = tmp_path / "r.yml"
    p.write_text(yaml.safe_dump(rule))
    return compile_rule(p)


SYSMON1 = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1}


def test_contains_is_case_insensitive(tmp_path):
    r = _rule(tmp_path, "sel:\n  CommandLine|contains: 'MiniDump'\ncondition: sel\n")
    assert r.matches({**SYSMON1, "CommandLine": "x minidump y"})
    assert not r.matches({**SYSMON1, "CommandLine": "x mini dump y"})


def test_logsource_pipeline_adds_eventid_and_channel(tmp_path):
    r = _rule(tmp_path, "sel:\n  CommandLine|contains: 'a'\ncondition: sel\n")
    assert not r.matches({"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 13, "CommandLine": "a"})
    assert not r.matches({"Channel": "Security", "EventID": 1, "CommandLine": "a"})


def test_all_modifier_and_lists(tmp_path):
    r = _rule(tmp_path, "sel:\n  CommandLine|contains|all: ['a1', 'b2']\ncondition: sel\n")
    assert r.matches({**SYSMON1, "CommandLine": "b2 a1"})
    assert not r.matches({**SYSMON1, "CommandLine": "a1"})


def test_not_and_1_of(tmp_path):
    r = _rule(tmp_path, """\
        sel:
          Image|endswith: '\\x.exe'
        filter_a:
          User: 'SYSTEM'
        filter_b:
          User|startswith: 'svc_'
        condition: sel and not 1 of filter_*
        """)
    assert r.matches({**SYSMON1, "Image": r"C:\x.exe", "User": "amy"})
    assert not r.matches({**SYSMON1, "Image": r"C:\x.exe", "User": "svc_backup"})
    assert not r.matches({**SYSMON1, "Image": r"C:\x.exe", "User": "system"})


def test_regex_and_missing_field(tmp_path):
    r = _rule(tmp_path, "sel:\n  Details|re: '^[0-9]{3}$'\ncondition: sel\n")
    assert r.matches({**SYSMON1, "Details": "123"})
    assert not r.matches({**SYSMON1, "Details": "1234"})
    assert not r.matches(SYSMON1)
