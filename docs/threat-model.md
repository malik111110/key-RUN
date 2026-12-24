# Keyrun threat model

## Security boundary

For an untrusted coding agent, run Keyrun and the agent under different OS UIDs. The owner controls the broker executable, its vault directory, and all executable, configuration and trust files it uses. The agent must have no sudo, debugging privilege, write access to those files or access to the owner's terminal, desktop automation interfaces or keychain session. The OS kernel and owner account, including its trusted login environment, are in the trusted computing base. Use the delegated socket as the agent's only route into Keyrun.

Same-user operation provides policy checks and keeps secrets out of the normal agent interface. It is unsuitable as a security boundary against a malicious agent. A process under the vault owner's identity can act as that owner on the private socket, alter owner-controlled software or output, use an available keychain, or interfere with the owner's interactive environment. Platform process protections are defense in depth and do not change this model.

## Threats and controls

- A copied vault or interrupted write yields either a complete previous vault or a complete new vault. Authenticated encryption detects corruption and tampering. Choose a strong, unique master password. Old backups can contain earlier credentials and policies. Local rollback by a privileged actor is outside the model.
- The kernel authenticates both sides of the socket connection. The broker distinguishes owner and delegated listeners, checks the UID before reading, and bounds requests and active connections. Store the socket in a directory whose ancestors the agent cannot replace.
- The agent cannot supply an absolute URL, arbitrary query, header, request body, SQL, SSH argument, process command, browser selector or cookie. Policies are exact and deny by default. The broker disables redirect following and proxy discovery, requires verified TLS or a pinned SSH host key, and checks policy again when resuming an approval.
- Raw remote errors, response headers, records and output are dropped. The agent observes application outcomes, timing, and a bounded row count for database actions. An authorized destination handles the plaintext and could deliberately encode information into these observations or disclose it directly. Configure only trusted services and scope server-side credentials to the minimum permissions needed. A fixed SSH command or SQL statement can still perform side effects if the operator configures it that way or the destination implements them.
- Secrets enter through the owner's no-echo terminal or a private owner-controlled SSH key file. They pass to trusted libraries in process memory. No environment injection, shell execution, plaintext export, or protocol endpoint for credential retrieval exists. Keyrun disables core dumps where supported and clears its own secret buffers when feasible. Networking dependencies and the OS can hold copies in memory. Root, compromised libraries, malware in the owner session, swap, and physical memory access are outside the guarantee.
- Audit records are sensitive operational metadata and are stored with owner-only permissions. They are local records that the owner can alter. Session lock and credential rotation prevent future use by this vault. Revoke earlier credentials at the issuer and consider previously accepted remote work separately.

## Offline case boundary

Use generated data when it preserves the failure. For a captured case, the owner reviews the released files and the relationships they disclose. Equality groups and a failure signature can carry sensitive information. A released copy can persist after the credential is revoked.

Give the coding agent only the reviewed case in its restricted workspace. Keep the live account, vault, broker socket and trusted verification reference in the environments that own them. The Linux runner launches prepared adapters with a private network namespace, a cleared environment and read-only access to the adapter and Java runtime. The maintainer controls the reference, adapter builds, runtime, and host.

`verified_offline` covers the expected failure and candidate assertions for the pinned inputs and artifacts. Build provenance and live access require separate evidence. A generated baseline tests a reconstruction of the reported failure. [Verifier commands](../examples/spring-boot-replay/README.md#verify-pinned-revisions)
