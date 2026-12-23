# Offline regression pilot

Test whether a maintainer can produce a useful failing test faster with Keyrun while sharing fewer customer details. Start with ten authorized resolved or seeded incidents across two integrations. Include failures that depend on formatting or relationships the current template may lose. Track actual incidents and evidence in the approved private workspace. Use synthetic references in this protocol.

## Run the comparison

1. Select incidents and record the expected baseline signature, required relationships, and disclosure authorization before building either reproduction. Identify which examples are generated and which rely on owner-approved observations.
2. Give developers matched work with comparable inputs. Rotate whether the manual or Keyrun path goes first. Record adapter installation and dependency preparation separately from recurring reproduction time. Start recurring timing when the developer receives the incident and stop once the baseline runs and fails with the expected signature. Count unsupported or unreproduced cases in the denominator.
3. Have an independent maintainer check the approved reference, pinned baseline and candidate, and result category. Record false verification, seeded raw-value leaks, and any provider call during replay. Record whether a second developer voluntarily reuses a case later.
4. Aggregate the measures below in a private decision record. Decide what time improvement counts as material before the first timed comparison. A failed or incomplete gate needs a reason and supporting observation.

## Per-incident record

| Field | Record privately |
| --- | --- |
| Scope | Synthetic incident ID, integration, seed or authorization, required relationship, expected signature |
| Timing | Participant role, order, setup minutes, manual recurring minutes, Keyrun recurring minutes |
| Evidence | Baseline match, candidate outcome, trusted verification result, failed or missing prerequisites |
| Disclosures | Seeded exposure result, replay provider-call count, excluded details, loss of required relationship |
| Adoption | Whether independent handoff succeeded and whether a developer reused the case later |

## Pilot gates

| Measure | Proposed target |
| --- | --- |
| Recurring time | Median under five minutes with a material improvement against matched manual work |
| Matched baseline failure | At least seven of ten incidents |
| Incorrect verification | Zero instances |
| Seeded source values in releases or diagnostics | Zero instances |
| Provider calls during replay | Zero calls |
| Independent adoption | A second developer voluntarily reuses a case on a later patch |

The pilot begins after a second developer completes the handoff and the incident set is authorized. This document provides the protocol and the fields for actual observations.
