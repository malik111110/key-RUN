# Public regression benchmark

Each case runs the same standalone test against the upstream fix and its first parent. The runner accepts a case only when the parent produces the named failure and the fix passes. A broken setup, timeout, or unrelated test failure makes the run fail.

| Scenario | Before the fix | With the fix |
| --- | --- | --- |
| A scheduled report export uses the CLI's default output format. The same test checks that CSV and JSON can both be selected explicitly. [Click #3079](https://github.com/pallets/click/pull/3079) | Missing format aborts the export. | The command emits the expected JSON. |
| A batch client handles a malformed UTF-16 response from a loopback HTTP server. Valid responses and malformed responses with an explicit charset serve as controls. [Requests #6097](https://github.com/psf/requests/pull/6097) | The JSON decoder's exception escapes the client's Requests-specific error handler. | The client returns an invalid-response outcome and reads the next healthy batch. |

Use Git and Python 3.12+ on macOS or Linux. Preparing the Requests case also requires pip, which installs hash-pinned wheels into the benchmark cache. Prepare once with network access, then replay from the local cache. Run from the repository root.

```sh
python3 benchmarks/oss/replay.py prepare
python3 benchmarks/oss/replay.py run
```

Use `--case click-export-default` or `--case requests-json-recovery` to select one case. Pass the same `--cache DIRECTORY` to both commands to change the cache location. The default is `target/oss-benchmark`. Replay archives pinned source from the local Git objects, runs it in a temporary directory, and prints JSON with both full revisions and observed outcomes. The suite needs no credentials.

## Isolated replay

On a Linux host with a merged `/usr` layout, Bubblewrap and user namespaces, mount only the benchmark, its cache, and the system files it needs. The Requests server and client share a private loopback interface. Add `sudo -n -u nobody --` before `bwrap` if the host permits it and the mounted files are readable by that account.

```sh
bwrap --unshare-all --unshare-user --disable-userns --die-with-parent --clearenv \
  --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --symlink usr/bin /bin --proc /proc --dev /dev --tmpfs /tmp \
  --ro-bind "$PWD/benchmarks/oss" /suite \
  --ro-bind "$PWD/target/oss-benchmark" /cache --chdir /tmp \
  /usr/bin/python3 /suite/replay.py run --cache /cache
```

Both cases produced their named baseline failures and passed on their upstream fixes on macOS ARM64 with Python 3.14.0 and on Linux ARM64 with Python 3.13.9 under Bubblewrap as `nobody`.

The benchmark measures whether public functional regressions can be replayed. Its `replay_ms` field measures worker startup and execution. The [measured pilot](../../docs/crm-pilot-protocol.md) tracks human reproduction time and uses Keyrun's CRM case verification separately.
