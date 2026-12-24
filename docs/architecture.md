# Keyrun architecture

Keyrun is a single executable with an owner CLI, an agent CLI, and a detached broker. Only the owner CLI reads secret input. Only the broker executes requests. Neither CLI receives credential material over the request protocol.

## Vault and lifecycle

The owner creates a private vault directory and chooses a master password. Argon2id (64 MiB, three passes, one lane) derives a wrapping key from a random salt. XChaCha20-Poly1305 wraps a random 256-bit data key and independently encrypts the whole vault with a fresh nonce for each write. The versioned envelope binds its header as associated data. The vault contains both credentials and policies. An exclusive kernel file lock serializes offline updates and broker ownership. Writes use a private temporary file, sync, rename, and directory sync. The optional native keychain stores the data key for that vault, while offline changes still require the master password.

`keyrun unlock` sends the data key to the broker over an inherited anonymous pipe and waits for readiness. The broker holds decrypted state for the session, with an idle timeout and a fixed maximum lifetime. `lock`, expiry, and handled termination close the listeners and cancel active operations. A remote operation the destination has accepted can still finish there. A session reload is required to apply policy changes or rotated credentials.

## Local IPC and authorization

The broker listens on a filesystem Unix socket in the owner's private directory for owner commands and same-UID requests. Optional isolation exposes a separate socket in a traversable directory protected against replacement by the agent. Peer UIDs come from the kernel. The delegated endpoint accepts only the configured distinct non-root UID and only agent operations. Frame, connection, execution and approval counts are bounded. Agents submit only aliases, action names, or exact HTTP method and path pairs. Broker resolution supplies the destination, authentication material, and fixed operation. Named `run` shortcuts use the same resolution and approval path.

An approval is a short-lived, one-use record bound to the initiating UID and the resolved immutable operation. The owner reviews and approves it from the private socket. The requestor resumes it by ID. Audit records contain a timestamp, peer UID, event, configured alias and broad outcome. They exclude request payloads, credential material and service output.

## Executors

| Executor | Destination and operation | Agent-visible result |
| --- | --- | --- |
| HTTP | One HTTPS origin per alias, explicit HTTP method and canonical path, with bearer, API-key header or Basic authentication | Fixed success or failure code |
| SSH | One hostname and port with an owner-pinned SHA-256 host-key fingerprint, and named noninteractive remote commands | Fixed success or failure code |
| PostgreSQL | One TLS-verified host, port and database, with a named fixed statement in a read-only transaction | Bounded row count |
| Browser form | One HTTPS origin with an owner-defined login page, form POST, session cookie and protected verification GET | Fixed success or failure code |

The browser executor implements a headless HTML form flow, optionally reading one hidden CSRF field from the configured login page. Cookies live in its private per-operation client. This supports conventional forms and protected verification endpoints. Interactive browser profiles, JavaScript, OAuth redirects, MFA and arbitrary browser automation are outside the MVP. Executors send credentials only to the configured service. HTTP redirects, proxy discovery and upstream output forwarding are disabled. The form executor can accept a POST redirect as a signal to probe the separately configured verification path, without consulting its `Location`.

Vault structures, executor policy and IPC messages are independent of Unix socket setup and filesystem permission checks. A Windows port can provide ACL-protected storage and a named-pipe transport with SID authorization.

## Offline case workflow

The owner can start with a generated CRM case or use the [owner-only HubSpot connector](owner-capture-credentials.md) for a bounded contact read and optional capture. Connector access uses the locked vault in a one-shot owner process. Reviewing a transformed preview and approving a case release are separate from authorizing the read.

`demo`, `inspect`, `test`, and `verify` operate without the vault or broker. The [CRM case format](case-format.md) carries synthetic contact identities and phone equality relationships. A case supplies data. The maintainer supplies the Java runtime and adapter JARs. On Linux, the replay runner uses Bubblewrap to give each adapter a restricted filesystem and private network namespace. It sends the fixture over standard input and accepts a bounded report of identities after each sync.

The verifier uses a separate, trusted reference to check the case files, Keyrun executable and both adapter artifacts. It returns `verified_offline` when the pinned baseline reproduces the declared failure and the pinned candidate passes on the same case. The maintainer retains responsibility for reviewing the adapter source and building the pinned revisions. See the [handoff procedure](agent-case-handoff.md) and [threat model](threat-model.md#offline-case-boundary).
