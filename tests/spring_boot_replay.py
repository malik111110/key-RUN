#!/usr/bin/env python3
"""Compare two prepared Spring Boot adapter artifacts against the same case."""
import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def replay(jar: Path, payload: str) -> list:
    result = subprocess.run(
        ["java", "-jar", str(jar)], input=payload, text=True,
        capture_output=True, check=True, timeout=30,
    )
    return json.loads(result.stdout)["identitiesAfterEachSync"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    case = ROOT / "examples/crm-sync"
    fixtures = json.loads((case / "fixtures.json").read_text())
    expect = json.loads((case / "expect.json").read_text())
    payload = json.dumps({"pages": fixtures["pages"], "repeat": expect["repeat"]})
    expected = expect["identitiesAfterEachSync"]
    missing_id = expect["failureSignature"]["identity"]
    baseline = replay(args.baseline, payload)
    candidate = replay(args.candidate, payload)
    assert baseline == [[identity for identity in sync if identity != missing_id] for sync in expected], baseline
    assert candidate == expected, candidate
    print("Baseline lost contact 101 on both syncs. Candidate retained all four identities twice.")


if __name__ == "__main__":
    main()
