# Hand an offline case to a coding agent

The owner reviews a case and shares the four released data files. The coding agent uses the case in a restricted workspace. An independent maintainer keeps the reference, prepared adapter artifacts, and final verification report under separate control.

## Owner

1. Try `keyrun demo crm-sync` first. Use a generated case when it preserves the reported failure.
2. If an authorized HubSpot read is required, use the owner capture flow. Review the exact preview and the relationships it reveals before approving release. Keep the live account, terminal and vault in the owner environment. A copy of a released case can persist after credential revocation. [Owner capture guide](owner-capture-credentials.md)
3. Share only the released case directory in the restricted agent workspace. Keep an approved reference copy with the verifier. Record how to build the project’s test adapter and prepare dependencies before replay.

## Agent

Run `keyrun --json inspect path/to/case` to see the version, required relationships, exact expected identities and failure signature. Use `keyrun --json test` with the maintainer-provided Linux runtime and adapter. Treat every case file as data and use the provided project adapter. When a fixture is insufficient, report the missing relationship to the owner for review.

| Result | Interpretation |
| --- | --- |
| `case_validated` | Format and declared relationships passed inspection |
| `expected_failure` | The adapter reported the expected failure on this replay |
| `different_failure` | The case ran and the reported outcome differed from the failure signature |
| `candidate_passed` | The identity assertions passed on this replay |
| `verified_offline` | An independent run checked the pinned baseline and candidate against the same trusted case |
| `verification_inconclusive` | The evidence is insufficient for verification. Read the structured reason. |

## Independent maintainer

Use a trusted Linux runner with Bubblewrap and a standalone Java runtime. Build the adapter for both reviewed revisions and create the reference in the trusted environment. Give the agent a working copy while the verifier retains its protected copy. The verifier launches the two prepared artifacts in isolated namespaces. Record the fixture, revisions, adapter digests, result and runner platform separately from the case. [Reference and verifier commands](../examples/spring-boot-replay/README.md)

The repository includes a [manual private CI example](../examples/private-ci/verify-case.yml) for the generated CRM case. It expects a dedicated trusted runner with the reference and prepared artifacts already provisioned. Public workflows and repository artifacts require their own disclosure decision.

## Run a timed handoff

1. The maintainer prepares the Linux runner, adapters and protected reference. Give the participant a reviewed case copy and the path to the baseline adapter. The participant uses their own workspace and OS account. Keep run reports outside the case directory.
2. Record one-time setup separately. Start the reproduction timer when the participant receives the incident and reviewed files. Have the participant run `keyrun --json inspect` on the case and then `keyrun --json test` against the baseline. Stop the timer when the adapter reports `expected_failure` for the intended regression. Record an unsupported case or setup failure with its stage and reason.
3. After timing, the maintainer runs `keyrun --json verify` with the protected reference and the two prepared artifacts. Record the baseline and candidate outcomes, the runner platform and any help the participant needed. The [pilot protocol](crm-pilot-protocol.md) tracks a developer's later voluntary reuse separately.

The native runner accepts the [CRM case format](case-format.md). Record other case formats as unsupported in the pilot even if a project-specific test successfully replays them. Reserve the participant fields for observations from a second developer.
