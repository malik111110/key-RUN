# Keyrun

Keyrun is a local Rust CLI for two workflows. Use the [credential broker](#configure-credentials) to let a coding agent run a specific HTTPS, SSH, PostgreSQL, or browser-form operation by alias. Use [offline regression cases](#reproduce-a-crm-regression-offline) to hand an agent reviewed CRM fixtures and reproduce a bug without sharing a live account.

Build Keyrun as a single binary for macOS or Linux. The broker starts when the owner unlocks the vault. Offline case inspection needs only the binary and case files. Isolated replay and verification run on Linux.

**Run untrusted agents under a separate OS user.** Same-user mode keeps secrets out of the normal CLI interface. A process under your UID can act as you. See the [threat model](docs/threat-model.md).

[![Keyrun promo preview. Delegate the action. Keep the credential.](assets/media/keyrun-promo-poster.jpg)](https://github.com/malik111110/key-RUN/raw/refs/heads/main/assets/media/keyrun-promo.mp4)

[Watch the 34-second promo (MP4)](https://github.com/malik111110/key-RUN/raw/refs/heads/main/assets/media/keyrun-promo.mp4) · [Brand assets](assets/brand/README.md)

## Install

Build and install from this checkout with Rust stable 1.93 or newer and the platform C toolchain.

```sh
cargo install --locked --path .
keyrun --version
keyrun completions zsh
```

`keyrun completions` supports Bash, Zsh, Fish and other shells listed in its help. For an agent under a different UID, install `keyrun` in a trusted location both users can execute, such as `/usr/local/bin/keyrun`.

If a matching archive is available, download it and its accompanying `.sha256` file. Verify the archive's SHA-256 before extracting and installing the binary. [GitHub Releases](https://github.com/malik111110/key-RUN/releases)

## Configure credentials

Start with one alias in the vault owner's terminal. Keyrun prompts for the provider, trusted destination, permitted operations, optional approval, and secret values. Passwords, tokens and login usernames use no-echo prompts. An SSH private key can be imported from an owner-only file.

```sh
keyrun init
keyrun add github
keyrun unlock
keyrun status
```

| Example alias | Choose | Configuration example |
| --- | --- | --- |
| `github` | `http` | `https://api.github.com`, permit `GET /user`, choose bearer authentication |
| `staging-server` | `ssh` | Trusted SSH hostname, port and independently verified `SHA256:` host-key fingerprint. Map `status` to a fixed noninteractive command. Keyrun supports password and OpenSSH key authentication, including Ed25519 keys. |
| `production-db` | `db` | PostgreSQL host, port, database and login. Map `list-users` to a fixed read-only statement such as `SELECT id FROM users`. Its result contains a row count capped at 10,000 rows. |
| `staging` | `browser` | HTTPS origin, login GET and POST paths, username and password field names, optional hidden CSRF field, session cookie name and protected verification GET path. This supports headless forms. |
| `deployment-check` | `keyrun shortcut add deployment-check` | Choose an existing alias and one of its authorized operations. |

HTTP accepts bearer, Basic, and API keys in `x-api-key`, `api-key`, or `private-token`. Routes are exact method and path pairs. Paths use ASCII letters, digits, `/`, `-`, `_`, `.`, and `~`, and exclude repeated slashes, dot segments, queries and fragments. HTTP submits an empty body. HTTPS and PostgreSQL verify the server using built-in public roots or a CA PEM file supplied during setup. A private CA replaces the public roots for that credential. SSH uses the pinned host key and discards terminal output. PostgreSQL uses a TLS-protected, read-only transaction and returns a bounded count.

Browser form authentication runs without a GUI and uses a private cookie jar for one operation. Configure a verification URL that rejects unauthenticated requests with `401`, `403`, or a redirect, and returns `2xx` only when authenticated. Keyrun probes it before and after login. JavaScript, external identity providers, interactive MFA, persistent browser profiles and cookie export are outside this flow.

## Let the agent run operations

Use the commands that match the aliases you configured. Run them under the dedicated agent OS user after setting up [isolation](#isolate-the-agent).

```sh
keyrun --json request github GET /user
keyrun --json ssh staging-server --action status
keyrun --json db production-db --action list-users
keyrun --json browser login staging
keyrun --json run deployment-check
```

`--json` emits one object with `ok`, `code`, and optional `data`. Exit status `0` means success, `1` means failure, and `3` means owner approval is required. A denied operation, failed remote operation, locked vault, and expired approval each have distinct codes. Set up the agent using [AGENTS.md](AGENTS.md).

If an operation requires approval, the agent shares the `data.id` from its `approval_required` response. Review the destination and fixed operation in your terminal. Approval is bound to the requesting UID, lasts up to two minutes within the current unlock session, and is consumed by one execution.

```sh
# Owner terminal
keyrun approvals
keyrun approve APPROVAL_ID
# Or keyrun deny APPROVAL_ID

# Agent terminal
keyrun --json resume APPROVAL_ID
```

## Isolate the agent

Use a dedicated, non-root local account for the agent, with its own home directory and workspace permissions. Keep the vault and its installation under the trusted owner’s control. Grant the agent no access to the owner’s desktop session, keychain or privilege escalation. As the vault owner, select a short, unique socket directory in a parent that the agent can traverse. The examples use the system’s sticky temporary directory. A fixed owner-controlled location can be used for longer-lived configuration.

```sh
# Vault owner, with an existing local account named keyrun-agent
keyrun lock
agent_uid=$(id -u keyrun-agent)
# On macOS use /private/tmp/keyrun-agent. On Linux use /tmp/keyrun-agent.
keyrun isolate --agent-uid "$agent_uid" --socket-dir /private/tmp/keyrun-agent
keyrun unlock
```

The directory is created with mode `0711` when absent. An existing directory must be owned by the vault owner, have that mode, and reside below safe, traversable ancestors. Use an actual path instead of a symlink. In the agent’s environment, configure `KEYRUN_SOCKET` to the resulting `agent.sock` path, or pass `--socket` explicitly. The path is operational metadata. The socket checks the kernel-reported UID, independently of its filesystem mode.

```sh
# Run these as the dedicated agent OS user
export KEYRUN_SOCKET=/private/tmp/keyrun-agent/agent.sock
keyrun --json status
keyrun --json request github GET /user
```

The isolation command configures access for an existing OS identity. Start the coding agent under that identity through your local account or process manager. `keyrun isolate --disable` removes delegation at the next unlock.

## Maintain the vault

```sh
keyrun lock
keyrun rotate github
keyrun policy production-db
keyrun remove staging-server
keyrun settings --idle-seconds 300 --session-seconds 3600
keyrun audit --limit 25
```

Lock before changing credentials or policy. Offline changes prompt for the master password. Rotation accepts replacement credential material. Create the replacement and revoke the previous value at the service when appropriate. A policy update replaces the alias's complete allowlist, and removes shortcuts it no longer permits. Removing a credential removes its shortcuts. The default idle timeout is five minutes and the maximum session is one hour. Audit entries use UNIX timestamps and rotate into one retained history file at 4 MiB.

The vault lives in `~/.keyrun` by default. Use `--vault-dir` with a short absolute path to manage another vault. Back up its encrypted `vault.kr` file and keep the master password separately. Older backups retain the credential values and permissions from their snapshot. Keyrun uses Argon2id and XChaCha20-Poly1305 through RustCrypto. [Argon2 crate](https://docs.rs/argon2/0.5.3/argon2/), [XChaCha20-Poly1305 crate](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/).

To opt into native keychain unlock, use `keyrun lock`, `keyrun keychain enable`, then `keyrun unlock --keychain`. macOS uses Keychain and Linux uses an available Secret Service session. The stored data key can unlock that vault, so use this convenience only in a trusted owner login. `keyrun keychain disable` removes the entry. The master password still authenticates offline edits.

## Reproduce a CRM regression offline

```sh
keyrun demo crm-sync
keyrun --json inspect examples/crm-sync
```

The demo shows how a CRM importer can lose one of two contacts that share a phone number. Both commands work on macOS and Linux without a vault or network access. The demo compares importer behavior on generated data. The inspector checks the [CRM case format](docs/case-format.md) and reports its declared relationships and expected failure.

For an application regression, run `keyrun test` with a maintainer-prepared Java adapter on Linux with Bubblewrap. An independent maintainer can run `keyrun verify` against the pinned baseline and fix using a protected reference. Start with the [Spring Boot replay example](examples/spring-boot-replay/README.md) or the [owner-to-agent handoff](docs/agent-case-handoff.md). For an authorized contact read or capture, see the [owner-only HubSpot guide](docs/owner-capture-credentials.md).

## Run the public regression benchmark

```sh
python3 benchmarks/oss/replay.py prepare
python3 benchmarks/oss/replay.py run
```

Prepare once with network access, Git, Python 3.12+, and pip. The standalone suite then runs from its local cache. It checks that the pinned Click and Requests baselines fail as expected and that the upstream fixes pass. The [benchmark guide](benchmarks/oss/README.md) includes Linux isolation and explains the reported timings. The [pilot protocol](docs/crm-pilot-protocol.md) tracks the separate comparison of manual reproduction with Keyrun.

## Develop and test

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked
python3 tests/e2e.py target/debug/keyrun --postgres
```

The end-to-end tests use Python 3, OpenSSL, synthetic credentials and local fixtures. Put `initdb`, `pg_ctl`, and `psql` on `PATH` for the PostgreSQL fixture. On a host with passwordless sudo for the `nobody` account, `--isolation` also verifies a distinct UID can use the delegated socket and cannot use the owner socket. CI tests macOS and Linux and runs the separate-UID case on Linux. The release workflow builds x86-64 and ARM64 archives with checksums when a matching `v*` tag is pushed.

## Documentation

- [Architecture](docs/architecture.md) and [threat model](docs/threat-model.md)
- [Agent setup for Codex, Claude Code, and other agents](AGENTS.md)
- [CRM case format](docs/case-format.md) and [handoff procedure](docs/agent-case-handoff.md)
- [Pilot evidence and remaining work](docs/crm-pilot-protocol.md)
