"""A small Sigma evaluator for testing rules against JSON events.

pySigma parses the rule and applies the Sysmon / Windows logsource pipelines
(which add the EventID and Channel conditions for each log category). This
module then walks the parsed condition tree and evaluates it against a dict.

It supports what the rules in this repo use: field equals / wildcards
(contains, startswith, endswith, all), regular expressions, numbers, null,
and and/or/not with "1 of" / "all of". Matching is case-insensitive, as in
the Sigma specification.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaCasedString,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


@dataclass
class CompiledRule:
    path: Path
    rule: SigmaRule
    condition: object

    @property
    def title(self) -> str:
        return self.rule.title

    @property
    def name(self) -> str:
        return self.path.stem

    def matches(self, event: dict) -> bool:
        return _eval(self.condition, event)


def compile_rule(path: Path) -> CompiledRule:
    collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    rule = collection.rules[0]
    pipeline = sysmon_pipeline() + windows_logsource_pipeline()
    pipeline.apply(rule)
    conditions = [c.parse() for c in rule.detection.parsed_condition]
    condition = conditions[0] if len(conditions) == 1 else ConditionOR(conditions)
    return CompiledRule(path, rule, condition)


def load_rules(directory: Path = RULES_DIR) -> list[CompiledRule]:
    return [compile_rule(p) for p in sorted(directory.glob("*.yml"))]


# --------------------------------------------------------------------------

def _eval(node, event: dict) -> bool:
    if isinstance(node, ConditionAND):
        return all(_eval(a, event) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval(a, event) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _match_value(node.value, event.get(node.field))
    if isinstance(node, ConditionValueExpression):  # keyword search across all fields
        return any(_match_value(node.value, v) for v in event.values())
    raise TypeError(f"Unsupported condition node: {type(node).__name__}")


def _match_value(expected, actual) -> bool:
    if isinstance(expected, SigmaNull):
        return actual in (None, "")
    if actual is None:
        return False
    if isinstance(expected, SigmaNumber):
        try:
            return int(str(actual), 0) == int(expected.number)
        except ValueError:
            return str(actual) == str(expected.number)
    if isinstance(expected, SigmaRegularExpression):
        return _regex(str(expected.regexp), _re_flags(expected)).search(str(actual)) is not None
    if isinstance(expected, SigmaString):
        flags = 0 if isinstance(expected, SigmaCasedString) else re.IGNORECASE
        return _wildcard_regex(_parts(expected), flags).fullmatch(str(actual)) is not None
    raise TypeError(f"Unsupported value type: {type(expected).__name__}")


def _re_flags(expected: SigmaRegularExpression) -> int:
    flags = 0
    for flag in expected.flags:
        flags |= expected.sigma_to_python_flags[flag]
    return flags


@lru_cache(maxsize=256)
def _regex(pattern: str, flags: int) -> re.Pattern:
    return re.compile(pattern, flags)


def _parts(value: SigmaString) -> tuple:
    return tuple(p if isinstance(p, str) else p.value for p in value.s)


@lru_cache(maxsize=4096)
def _wildcard_regex(parts: tuple, flags: int) -> re.Pattern:
    out = []
    for p in parts:
        if p == SpecialChars.WILDCARD_MULTI.value:
            out.append(".*")
        elif p == SpecialChars.WILDCARD_SINGLE.value:
            out.append(".")
        else:
            out.append(re.escape(p))
    return re.compile("".join(out), flags | re.DOTALL)
