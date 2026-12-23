#!/usr/bin/env python3
"""Replay public upstream regressions against pinned before and after revisions."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile
import time


SUITE = Path(__file__).resolve().parent
DEFAULT_CACHE = SUITE.parent.parent / "target" / "oss-benchmark"
PASS = (0, "PASS")
KNOWN_FAILURE_EXIT = 10


@dataclass(frozen=True)
class Case:
    name: str
    upstream: str
    baseline: str
    candidate: str
    source: str
    package: str
    baseline_signature: str
    requirements: str | None = None


CASES = {
    "click-export-default": Case(
        name="click-export-default",
        upstream="pallets/click",
        baseline="2ed395b0b5ac4d56553ff715335f456f812cdc78",
        candidate="27aaed3fe5bcd6adedd6e91de234914af9859cf1",
        source="src",
        package="click",
        baseline_signature="default-export-format-missing",
    ),
    "requests-json-recovery": Case(
        name="requests-json-recovery",
        upstream="psf/requests",
        baseline="8bce583b9547c7b82d44c8e97f37cf9a16cbe758",
        candidate="2d5517682b3b38547634d153cea43d48fbc8cdb5",
        source=".",
        package="requests",
        baseline_signature="malformed-json-escaped-recovery",
        requirements="requests-requirements.txt",
    ),
}

# Use the archived source before any dependency directory. Ignore host site
# packages, user startup hooks, and PYTHONPATH when starting the worker.
WORKER = """
from importlib.util import find_spec
from pathlib import Path
import runpy
import sys

test, source, package, *dependencies = sys.argv[1:]
sys.path.insert(0, source)
sys.path.extend(dependencies)
spec = find_spec(package)
if spec is None or not Path(spec.origin).is_relative_to(source):
    raise RuntimeError(f"Expected {package} to resolve within the archived source")
runpy.run_path(test, run_name="__main__")
"""


def prepare(case, cache):
    repo = cache / case.name
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "--bare", "--quiet", repo], check=True)
    fetch = [
        "git", "-C", repo, "fetch", "--quiet", "--depth=1",
        f"https://github.com/{case.upstream}.git",
        f"+{case.baseline}:refs/heads/baseline",
        f"+{case.candidate}:refs/heads/candidate",
    ]
    subprocess.run(fetch, check=True, timeout=120)
    if case.requirements:
        subprocess.run(
            [
                sys.executable, "-m", "pip", "--isolated", "--disable-pip-version-check",
                "install", "--no-input", "--no-compile", "--only-binary=:all:", "--no-deps",
                "--require-hashes", "--upgrade", "--target", cache / f"{case.name}-deps",
                "--requirement", SUITE / case.requirements,
            ],
            check=True, timeout=120, stdout=sys.stderr,
        )
    print(f"Prepared {case.name}", file=sys.stderr)


def run_revision(case, revision, repo, stage):
    dependencies = []
    if case.requirements:
        directory = repo.with_name(f"{case.name}-deps")
        if not directory.is_dir():
            raise RuntimeError(f"Missing benchmark dependencies at {directory}. Run prepare.")
        dependencies.append(directory)
    env = {
        "HOME": str(stage),
        "PATH": os.defpath,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
    }
    git = ["git", "-c", "protocol.allow=never", "-c", f"safe.directory={repo}", "-C", repo]
    archive = stage / "source.tar"
    with archive.open("wb") as output:
        subprocess.run(
            [*git, "archive", revision], stdout=output, env=env, check=True, timeout=30
        )
    tree = stage / "tree"
    with tarfile.open(archive) as source:
        source.extractall(tree, filter="data")
    started = time.perf_counter()
    result = subprocess.run(
        [
            sys.executable, "-I", "-S", "-B", "-c", WORKER,
            SUITE / f"{case.name}.py", tree / case.source, case.package, *dependencies,
        ],
        cwd=stage, env=env, capture_output=True, text=True, timeout=15,
    )
    return result, round((time.perf_counter() - started) * 1000, 1)


def replay(case, cache):
    expected_failure = (KNOWN_FAILURE_EXIT, case.baseline_signature)
    variants = (
        ("baseline", case.baseline, expected_failure, "expected_failure"),
        ("candidate", case.candidate, PASS, "pass"),
    )
    observations = {}
    for name, revision, expected, outcome in variants:
        with tempfile.TemporaryDirectory(prefix="keyrun-oss-") as stage:
            result, elapsed_ms = run_revision(case, revision, cache / case.name, Path(stage))
        output = result.stdout.strip()
        if (result.returncode, output) != expected or result.stderr:
            raise RuntimeError(
                f"{case.name} {name} ({revision}) expected {expected!r} and empty stderr. "
                f"Got exit {result.returncode}, stdout {output!r}, stderr {result.stderr.strip()!r}"
            )
        observations[name] = {
            "revision": revision,
            "outcome": outcome,
            "observation": output,
            "replay_ms": elapsed_ms,
        }
    return {"case": case.name, "upstream": case.upstream, **observations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "run"))
    parser.add_argument("--case", choices=CASES, help="select a single case (default: all)")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args()
    cases = [CASES[args.case]] if args.case else CASES.values()
    cache = args.cache.resolve()
    try:
        if args.command == "prepare":
            for case in cases:
                prepare(case, cache)
        else:
            report = {
                "platform": f"{platform.system()} {platform.machine()}",
                "python": platform.python_version(),
                "cases": [replay(case, cache) for case in cases],
            }
            print(json.dumps(report, indent=2))
    except (OSError, subprocess.SubprocessError, tarfile.TarError, RuntimeError) as exc:
        parser.exit(1, f"Benchmark failed: {exc}\n")


if __name__ == "__main__":
    main()
