# Public regression benchmark

Each case runs the same standalone test against the upstream fix and its first parent. The runner accepts a case only when the parent produces the named failure and the fix passes. A broken setup, timeout, or unrelated test failure makes the run fail.

| Scenario | Before the fix | With the fix |
| --- | --- | --- |
| A scheduled report export uses the CLI's default output format. The same test checks that CSV and JSON can both be selected explicitly. [Click #3079](https://github.com/pallets/click/pull/3079) | Missing format aborts the export. | The command emits the expected JSON. |

Use Git and Python 3.12+ on macOS or Linux. Prepare once with network access, then replay from the local cache. Run from the repository root.

```sh
python3 benchmarks/oss/replay.py prepare
python3 benchmarks/oss/replay.py run
```

Use `--case click-export-default` to run just this case. Pass the same `--cache DIRECTORY` to both commands to use another location. The default is `target/oss-benchmark`. The replay archives the pinned source from the local Git objects, runs it in a temporary directory, and prints JSON with both full revisions and observed outcomes. Stage only the benchmark and its prepared cache if running it in an OS sandbox. The suite needs no credentials.

The benchmark measures whether public functional regressions can be replayed. Its `replay_ms` field measures worker startup and execution. The [measured pilot](../../docs/crm-pilot-protocol.md) tracks human reproduction time and uses Keyrun's CRM case verification separately.
