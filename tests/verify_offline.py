#!/usr/bin/env python3
"""Validate the verifier with a prepared pair of sample artifacts on Linux."""
import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("keyrun", "java_home", "baseline", "candidate"):
        parser.add_argument(path, type=Path)
    parser.add_argument("baseline_revision")
    parser.add_argument("candidate_revision")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        scratch = Path(temporary)
        case = scratch / "case"
        shutil.copytree(ROOT / "examples/crm-sync", case)
        reference = scratch / "reference.json"

        def pin(baseline=args.baseline, candidate=args.candidate):
            reference.write_text(json.dumps({
                "version": 1,
                "verifierSha256": digest(args.keyrun),
                "caseSha256": {key: digest(case / name) for key, name in {
                    "manifest": "case.json", "fixtures": "fixtures.json",
                    "expectations": "expect.json", "notes": "README.md",
                }.items()},
                "baseline": {"revision": args.baseline_revision, "artifactSha256": digest(baseline)},
                "candidate": {"revision": args.candidate_revision, "artifactSha256": digest(candidate)},
            }))

        def verify(code, *, baseline=args.baseline, candidate=args.candidate, reason=None):
            result = subprocess.run(
                [str(args.keyrun.resolve()), "--json", "verify", str(case), "--reference", str(reference),
                 "--baseline", str(baseline), "--candidate", str(candidate), "--java-home", str(args.java_home)],
                capture_output=True, text=True, timeout=70,
            )
            report = json.loads(result.stdout)
            assert report["code"] == code, report
            assert (result.returncode == 0) == (code == "verified_offline"), report
            if reason:
                assert report["data"]["reason"] == reason, report
            return report

        pin()
        verified = verify("verified_offline")
        assert verified["data"]["baselineOutcome"] == "expected_failure", verified
        assert verified["data"]["candidateOutcome"] == "candidate_passed", verified
        verify("cli_error", candidate=args.baseline)
        assertions = case / "expect.json"
        original = assertions.read_text()
        altered = json.loads(original)
        altered["failureSignature"]["identity"]["contact"] = 102
        assertions.write_text(json.dumps(altered))
        verify("cli_error")
        pin()
        verify("verification_inconclusive", reason="baseline_signature_mismatch")
        assertions.write_text(original)
        pin(baseline=args.candidate)
        verify("verification_inconclusive", baseline=args.candidate, reason="baseline_signature_mismatch")
        pin(candidate=args.baseline)
        verify("verification_inconclusive", candidate=args.baseline, reason="candidate_assertions_failed")
        unavailable = scratch / "invalid.jar"
        unavailable.write_bytes(b"synthetic non-executable adapter")
        pin(baseline=unavailable)
        verify("verification_inconclusive", baseline=unavailable, reason="baseline_replay_unavailable")
    print("Pinned verification and all negative controls passed.")


if __name__ == "__main__":
    main()
