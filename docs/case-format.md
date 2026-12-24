# CRM regression case v1

A case is a small set of data files. `keyrun inspect DIRECTORY` validates the files and reports `case_validated`. Validation confirms the format and declared relationships. Owner approval, test outcomes, and independent verification are separate evidence. Keep test results outside the approved case. The bundled [synthetic example](../examples/crm-sync/) can be inspected directly.

| File | Purpose |
| --- | --- |
| `case.json` | Version, case ID, source, permitted fields, required relationships, and provenance |
| `fixtures.json` | Ordered generated pages and synthetic contacts |
| `expect.json` | Repeated sync count, exact identities after each sync, and failure signature |
| `README.md` | Case author’s generated explanation of the failure, expected behavior, and limitations |

The JSON files allow 32 KiB each and reject unknown fields, types, and case versions. The notes file allows 8 KiB. The inspector checks its file type and size and treats its contents as opaque. The inspector opens these four named files relative to the case directory without following symlinks. Paths allow up to 1024 bytes and exclude parent traversal. Inspect output contains structured case metadata and synthetic identity aliases.

## Identities, relationships, and source

`version` is `1`. `case` is a lowercase identifier of up to 48 characters using letters, digits, and hyphens. `source.kind` is `synthetic` or `hubspot_contacts`. A case from the [HubSpot capture flow](owner-capture-credentials.md) declares a positive `connectorVersion`. The inspector validates the declaration as data.

`permittedFields` contains `account`, `contact`, and `phone` exactly once. Each identity is a pair of case-local integers between 1 and 999. The pair must be unique across the fixture. One to eight nonempty pages hold up to 32 contacts in replay order. Each contact has a `phone.state` of `missing`, `null`, `empty`, or `value`. A value carries an integer `suffix` from 0 to 99 that represents a fictional number in the form `+1 202-555-01NN`. Repeated nonempty values retain exact equality. The other three states remain distinct.

`required.distinctIdentities` is the fixture identity count. `required.phoneEqualityGroups` lists every group with a shared nonempty value by its identities. Group and member order have no effect on validation. Original identifiers, credential material, lookup tables, URLs, executable content, and provider fields have no representation in this schema.

`provenance` describes identities, phone equality, page boundaries, and the failure signature using `generated`, `derived`, or `observed`. All four fields are generated for a synthetic case. For a capture declaration the aliases and page boundaries are generated, phone equality is derived, and the failure signature is observed or derived. The producer and reviewer are responsible for the accuracy of these declarations. Generated page boundaries cannot support a claim about a live paging failure.

## Expected results

`repeat` is between two and five. V1 replays the same ordered pages on each sync. Each entry in `identitiesAfterEachSync` enumerates the exact composite identities that should exist once after the corresponding sync. Use `confirmed_missing_identity` only when a particular missing identity is known. `reported_missing_count` records a weaker report. Both use a one-based `sync` index.

Run the bundled comparison and inspect its source case from the repository root.

```sh
keyrun demo crm-sync
keyrun --json inspect examples/crm-sync
```

The demo executes four in-memory importer variants. The first discards the required phone relationship and is inconclusive. The second reproduces the missing contact. The third duplicates rows on the second sync and fails differently. The account-and-contact-keyed variant passes both exact identity comparisons. Those outcomes apply to the generated demo. Independently verified application results require the project adapter and restricted runner.

## Capture transformation

The contact transformer uses only ordered phone states from approved records. It assigns case-local contact identifiers and replaces each exact nonempty phone equality group with an alias. Generated pages and synthetic identifiers carry their own provenance. An owner can supply a confirmed missing contact or a weaker missing-count report. The transformer produces only the approved case fields and generated notes. The first capture template handles exact equality, with normalization-sensitive cases outside its evidence scope.
