"""Rule tests.

1. Real data: each rule matches exactly the expected events in the OTRF
   recordings, and nothing in the other recordings.
2. Tuning: hand-written benign events must not fire; evasion variants must.
3. Quality: every rule has the metadata a SOC needs to triage an alert.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest
import yaml

from detections.data import datasets, load_jsonl
from detections.engine import RULES_DIR, load_rules

TESTS = Path(__file__).resolve().parent
EXPECT = yaml.safe_load((TESTS / "expectations.yml").read_text())
RULES = {r.name: r for r in load_rules()}
DATA = datasets()
SAMPLES = load_jsonl(TESTS / "samples.jsonl")


def test_every_rule_has_expectations():
    assert set(RULES) == set(EXPECT), "add the rule to tests/expectations.yml"


@pytest.mark.parametrize("rule", sorted(RULES))
@pytest.mark.parametrize("dataset", sorted(DATA))
def test_real_recordings(rule, dataset):
    expected = EXPECT[rule].get(dataset, 0)
    actual = sum(RULES[rule].matches(e) for e in DATA[dataset])
    assert actual == expected, f"{rule} matched {actual} events in {dataset}, expected {expected}"


@pytest.mark.parametrize("sample", SAMPLES, ids=[s["_why"] for s in SAMPLES])
def test_tuning_samples(sample):
    event = {k: v for k, v in sample.items() if not k.startswith("_")}
    assert RULES[sample["_rule"]].matches(event) is sample["_match"], sample["_why"]


@pytest.mark.parametrize("path", sorted(RULES_DIR.glob("*.yml")), ids=lambda p: p.stem)
def test_rule_quality(path):
    rule = yaml.safe_load(path.read_text())
    uuid.UUID(rule["id"])
    assert rule["level"] in {"informational", "low", "medium", "high", "critical"}
    assert rule.get("falsepositives"), "say what could trigger this legitimately"
    assert rule.get("description") and rule.get("author") and rule.get("references")
    assert any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t) for t in rule["tags"]), "needs an ATT&CK technique tag"
    ls = rule["logsource"]
    prefix = {"process_creation": "proc_creation_win_", "process_access": "proc_access_win_",
              "registry_set": "registry_set_win_"}.get(ls.get("category"), f"win_{ls.get('service')}_")
    assert path.stem.startswith(prefix), f"file name should start with {prefix}"


def test_rule_ids_are_unique():
    ids = [yaml.safe_load(p.read_text())["id"] for p in RULES_DIR.glob("*.yml")]
    assert len(ids) == len(set(ids))
