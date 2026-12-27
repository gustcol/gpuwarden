#!/usr/bin/env python3
"""Says what a JSON scan report has to say about one rule and one set of objects.

usage: rule-check.py REPORT RULE SELECTOR...
SELECTOR is ns:NAME (the namespace, or a finding on it), obj:Kind/name, or
any: (every finding of the rule, for a Slurm report).

Prints one of: found, quiet, skipped(REASON), not-judged(REASON). A rule that
was not judged is never quiet. quiet-with-note(REASON) means no finding, and a
note about the rule that names none of the objects.
"""

import json
import sys


def matches(resource: dict[str, str], selectors: list[str]) -> bool:
    kind, name = resource.get("kind", ""), resource.get("name", "")
    for selector in selectors:
        how, _, value = selector.partition(":")
        if how == "any":
            return True
        if how == "ns" and (resource.get("namespace") == value or (kind == "Namespace" and name == value)):
            return True
        if how == "obj" and f"{kind}/{name}" == value:
            return True
    return False


def judge(report: dict, rule: str, selectors: list[str]) -> str:
    for finding in report.get("findings") or []:
        if finding.get("ruleId") == rule and matches(finding.get("resource") or {}, selectors):
            return "found"
    for skip in report.get("skippedRules") or []:
        if skip.get("ruleId") == rule:
            return f"skipped({skip.get('reason', '?')})"
    spaces = {s.partition(":")[2] for s in selectors if s.startswith("ns:")}
    notes = [n for n in report.get("notes") or [] if n.get("ruleId") == rule]
    for note in notes:
        if spaces & set(note.get("namespaces") or []):
            return f"not-judged({note.get('reason', '?')})"
    if notes:
        return f"quiet-with-note({notes[0].get('reason', '?')})"
    return "quiet"


def main(argv: list[str]) -> int:
    if len(argv) < 4 or any(not s.startswith(("ns:", "obj:", "any:")) for s in argv[3:]):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as handle:
            report = json.load(handle)
        if not isinstance(report.get("findings"), list):
            raise ValueError("no findings list")
    except (OSError, ValueError, AttributeError) as err:
        print(f"cannot read {argv[1]}: {err}", file=sys.stderr)
        return 2
    print(judge(report, argv[2], argv[3:]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
