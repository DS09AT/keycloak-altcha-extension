#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fails when a method's CRAP score exceeds the limit.

CRAP = complexity^2 * (1 - coverage)^3 + complexity, with complexity and instruction coverage taken
from the JaCoCo XML report. No maintained Maven plugin computes it, hence this script.
"""
import sys
import xml.etree.ElementTree as ET

LIMIT = 5.0


def counter(method, kind):
    for node in method.findall("counter"):
        if node.get("type") == kind:
            return int(node.get("missed")), int(node.get("covered"))
    return 0, 0


def main(report):
    # The report comes from this build; it holds no external entities.
    root = ET.parse(report).getroot()
    violations = []
    checked = 0
    for cls in root.iter("class"):
        for method in cls.findall("method"):
            missed, covered = counter(method, "COMPLEXITY")
            complexity = missed + covered
            missed, covered = counter(method, "INSTRUCTION")
            coverage = covered / (missed + covered) if missed + covered else 1.0
            crap = complexity ** 2 * (1 - coverage) ** 3 + complexity
            checked += 1
            if crap > LIMIT:
                violations.append(f"{cls.get('name')}.{method.get('name')}{method.get('desc')}: CRAP {crap:.2f}")
    for violation in violations:
        print(violation)
    print(f"CRAP check: {checked} methods, {len(violations)} above {LIMIT}")
    return 1 if violations or checked == 0 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "target/site/jacoco/jacoco.xml"))
