# Replay the CRM case against Spring Boot

This standalone example runs a Spring-managed importer against a disposable H2 store. The project test adapter has no dependency on Keyrun. Each invocation starts with an empty store and retains it between syncs. Both sample revisions consume the same generated case and use the same adapter.

## Prepare the two artifacts

Use Java 17 or newer and Maven. Run the online preparation once from the Keyrun repository root. Use the Git commit under review as the candidate. [Spring Boot requirements](https://docs.spring.io/spring-boot/4.0/system-requirements.html)

```sh
baseline=$(cat examples/spring-boot-replay/baseline-revision.txt)
candidate=$(git rev-parse HEAD)
replay_dir=$(mktemp -d)
mkdir "$replay_dir/baseline" "$replay_dir/candidate"
for revision in baseline candidate; do
  if [ "$revision" = baseline ]; then commit=$baseline; else commit=$candidate; fi
  git archive "$commit" examples/spring-boot-replay | tar -x -C "$replay_dir/$revision"
  mvn -B -f "$replay_dir/$revision/examples/spring-boot-replay/pom.xml" package
done
```

## Run with the prepared artifacts

```sh
python3 tests/spring_boot_replay.py \
  "$replay_dir/baseline/examples/spring-boot-replay/target/crm-replay-1.0.0.jar" \
  "$replay_dir/candidate/examples/spring-boot-replay/target/crm-replay-1.0.0.jar"
```

The protocol is JSON over standard input and output. The input has the approved `fixtures.json` pages and a `repeat` count from `expect.json`. The adapter applies those pages in order on every sync. Its output has one ordered `identitiesAfterEachSync` array, with one list of stored `{account, contact}` objects per sync. The test compares exact identity lists, including duplicates. A startup or build failure fails the comparison.

The example uses local dependencies prepared ahead of time. The standalone comparison exercises the sample importer. The sections below show how to run the same case through Keyrun with Linux isolation and a trusted reference.

## Enforce offline execution on Linux

Install Bubblewrap and use a Linux host with unprivileged user namespaces and a merged `/usr`. Prepare a standalone Java runtime directory with `bin/java`, and build the adapter in a trusted environment first. The operator selects these paths. The case supplies only input data. [Bubblewrap documentation](https://github.com/containers/bubblewrap#sandboxing)

```sh
keyrun --json test examples/crm-sync \
  --adapter examples/spring-boot-replay/target/crm-replay-1.0.0.jar \
  --java-home /path/to/prepared-jdk
```

The test runner starts a private network and process namespace and a small filesystem with a read-only adapter and JDK. It supplies no owner home, vault or broker path. Adapter stderr and invalid reports are discarded. A case mismatch, missing dependency or unavailable sandbox returns a failure. `candidate_passed` means the reported identity sets match this replay. Independent verification requires trusted reference inputs and a baseline comparison.

## Verify pinned revisions

An independent maintainer builds both reviewed revisions, selects the approved reference case and runtime, and generates a trusted manifest. Store the manifest with the reviewed artifacts outside the agent’s workspace. Use the same Keyrun executable for generating the reference and verification. The manifest binds the revisions to prepared JAR bytes. The verifier uses those reviewed bytes and does not attest to the separate build process.

```sh
python3 examples/spring-boot-replay/reference.py examples/crm-sync /path/to/keyrun \
  "$baseline" /path/to/baseline.jar "$candidate" /path/to/candidate.jar > /trusted/reference.json
/path/to/keyrun --json verify examples/crm-sync --reference /trusted/reference.json \
  --baseline /path/to/baseline.jar --candidate /path/to/candidate.jar \
  --java-home /path/to/prepared-jdk > /trusted/result.json
```

A verified result requires the baseline to execute and produce the expected failure signature and the candidate to pass the same case. The executable, both JARs, and all four case files must match the trusted reference. This checks the approved sample's reported behavior. The runner assumes a trusted build, adapter protocol implementation, reference manifest, operating system, and runtime. Review candidate source independently before drawing conclusions beyond this case.

## Offline reproduction acceptance checks

Run both the pinned replay comparison and the generated project holdouts before treating the sample regression as complete. After Maven dependencies are prepared, the holdouts run offline through the Spring JDBC importer and inspect its disposable database.

```sh
mvn -o -f examples/spring-boot-replay/pom.xml test
```

The first holdout repeats a sync with the same external contact ID in two accounts. The second changes a phone between syncs, checks that the original identity set is stable, and reads the updated phone back from the store. These inputs are generated and separate from any captured case.
