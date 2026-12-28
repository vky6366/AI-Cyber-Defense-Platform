"""Offline detection quality evaluation.

Runs the labeled dataset in evals/dataset.json through the same parser +
rule engine + correlation used by the API (no database required) and reports:
  * case-level pass rate (incident count, severity, required techniques)
  * technique recall (did expected techniques appear?)
  * benign false-positive count

Usage:  python -m evals.run_eval [--write evals/report.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.parsers import ParsedEvent, parse_content, parse_json_items  # noqa: E402
from app.pipeline import correlate  # noqa: E402
from app.rules import SEVERITY_ORDER, evaluate_rules  # noqa: E402


def _case_events(case: dict) -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    if case.get("files"):
        for item in case["files"]:
            path = ROOT / item["path"]
            fmt, parsed = parse_content(item["name"], path.read_text(encoding="utf-8"), forced_format=case.get("format"))
            events.extend(parsed)
    elif "json" in case:
        events.extend(parse_json_items(case["json"]))
    elif "logs" in case:
        fmt, parsed = parse_content("eval.log", case["logs"], forced_format=case.get("format"))
        events.extend(parsed)
    return events


def run() -> dict:
    dataset = json.loads((ROOT / "evals" / "dataset.json").read_text(encoding="utf-8"))
    results = []
    expected_techniques_total = 0
    expected_techniques_found = 0

    for case in dataset["cases"]:
        events = _case_events(case)
        findings = evaluate_rules(events)
        groups = correlate(findings)
        incidents = list(groups.values())

        severity = None
        if incidents:
            severity = max(
                (f.severity for group in incidents for f in group),
                key=lambda s: SEVERITY_ORDER.get(s, 0),
            )
        techniques = sorted({f.technique for f in findings})

        expected = case["expected"]
        exp_techniques = expected.get("techniques_include", [])
        expected_techniques_total += len(exp_techniques)
        found_here = [t for t in exp_techniques if t in techniques]
        expected_techniques_found += len(found_here)

        checks = {
            "incident_count": len(incidents) == expected["incidents"],
            "severity": severity == expected.get("severity"),
            "techniques": len(found_here) == len(exp_techniques),
        }
        results.append(
            {
                "id": case["id"],
                "description": case["description"],
                "passed": all(checks.values()),
                "checks": checks,
                "expected": expected,
                "actual": {
                    "events": len(events),
                    "incidents": len(incidents),
                    "severity": severity,
                    "techniques": techniques,
                },
            }
        )

    passed = sum(1 for r in results if r["passed"])
    benign = [r for r in results if r["expected"]["incidents"] == 0]
    benign_fp = sum(1 for r in benign if r["actual"]["incidents"] > 0)
    summary = {
        "cases": len(results),
        "passed": passed,
        "pass_rate": round(passed / max(len(results), 1) * 100, 1),
        "technique_recall": round(expected_techniques_found / max(expected_techniques_total, 1) * 100, 1),
        "benign_cases": len(benign),
        "benign_false_positives": benign_fp,
        "results": results,
    }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", default=str(ROOT / "evals" / "report.json"))
    args = parser.parse_args()
    summary = run()

    print("\nKavach AI detection eval")
    print("=" * 78)
    for r in summary["results"]:
        mark = "PASS" if r["passed"] else "FAIL"
        print(f"[{mark}] {r['id']:<28} incidents={r['actual']['incidents']} severity={r['actual']['severity']} techniques={','.join(r['actual']['techniques']) or '-'}")
        if not r["passed"]:
            print(f"       expected={r['expected']} checks={r['checks']}")
    print("=" * 78)
    print(
        f"Cases passed: {summary['passed']}/{summary['cases']} ({summary['pass_rate']}%) | "
        f"Technique recall: {summary['technique_recall']}% | "
        f"Benign false positives: {summary['benign_false_positives']}/{summary['benign_cases']}"
    )
    Path(args.write).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Report written to {args.write}")
    if summary["passed"] != summary["cases"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
