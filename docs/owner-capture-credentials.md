# Owner credential access for CRM capture

## Decision

Keep owner-only CRM connector tokens in Keyrun’s existing encrypted vault. The owner’s one-shot CLI prompts for the master password through the controlling terminal and requires the vault lock. The process reads the selected connector token, completes the reviewed operation, and exits. It releases only that operation’s permitted result.

Keyrun’s optional native keychain continues to store the vault data key for broker unlock. A separate native per-token store would add a second credential lifecycle with different behavior on desktop and headless hosts. Reconsider a dedicated store if repeated owner capture makes the master-password flow a measurable obstacle. Credential rotation and backup continue to use the existing vault operations. Existing entries stay in their current format and keep their existing permissions.

## Boundary

The new credential variant identifies an owner-only HubSpot contacts token. It provides no broker operations, delegated socket grants, or `run` shortcuts. The installed connector controls the destination, method and request shape. The owner provides record references and authorizes each bounded action in the private terminal. Acquisition and disclosure approval remain separate.

An unavailable, locked, damaged, or unsafe vault produces a bounded local error. The operation requires the broker session to be locked first. Offline parsing, demo, replay and verification remain independent of credential storage. A case describes input data and evidence, while the owner CLI resolves credentials entirely outside the case.

## Evidence

The reused password-backed store passed synthetic lifecycle, interoperability and permission tests on macOS and Linux. A local ARM64 Linux run also confirmed successful operations under a distinct agent UID and denial of the private owner socket. These checks cover the existing vault and broker. The dedicated connector has its own fixture gate before use with an authorized account.

## Check contact read access

Run `keyrun add hubspot` in the locked owner's vault and choose `hubspot` as the credential type. Run `keyrun --json check hubspot` from the owner terminal. After checking the master password, Keyrun asks for a known numeric contact ID privately and requires confirmation for a single contact read. The result reports the scoped read outcome. It carries no provider message, contact record, or reference. [HubSpot contact read API](https://developers.hubspot.com/docs/api-reference/2026-03/crm/objects/contacts/get-contact)

## Preview a capture

`keyrun capture hubspot contacts --case crm-sync` prompts privately for up to four known records and the owner’s failure report. Confirm the fixed equality template and the read scope. Keyrun reads `phone` through the installed contacts endpoint, generates aliases and pages in memory, then displays the four transformed files in the controlling terminal. The preview and CLI status are separate. For a preview alone, omit the output path. To prepare a release, create a private parent directory and pass a new absolute destination. After preview, the owner confirms release separately.

```sh
install -d -m 700 "$HOME/keyrun-cases"
keyrun capture hubspot contacts --case crm-sync --output "$HOME/keyrun-cases/crm-sync"
```

Only the four reviewed files are written. Keyrun stages a private directory and publishes it atomically without replacing an existing entry. A release is a local data handoff. Copying or publishing the approved case is a separate owner decision.
