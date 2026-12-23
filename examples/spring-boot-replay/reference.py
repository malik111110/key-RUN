#!/usr/bin/env python3
"""Create a reference from artifacts independently built from two reviewed revisions."""
import argparse
import hashlib
import json
from pathlib import Path


def digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", type=Path)
    parser.add_argument("verifier", type=Path)
    parser.add_argument("baseline_revision")
    parser.add_argument("baseline_jar", type=Path)
    parser.add_argument("candidate_revision")
    parser.add_argument("candidate_jar", type=Path)
    args = parser.parse_args()
    print(json.dumps({
        "version": 1,
        "verifierSha256": digest(args.verifier),
        "caseSha256": {key: digest(args.case / name) for key, name in {
            "manifest": "case.json", "fixtures": "fixtures.json",
            "expectations": "expect.json", "notes": "README.md",
        }.items()},
        "baseline": {"revision": args.baseline_revision, "artifactSha256": digest(args.baseline_jar)},
        "candidate": {"revision": args.candidate_revision, "artifactSha256": digest(args.candidate_jar)},
    }, indent=2))


if __name__ == "__main__":
    main()
