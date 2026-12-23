use crate::{
    audit, broker, cases,
    executor::hubspot,
    model::{Delegate, Method, Operation, Provider, SessionPolicy, Vault},
    platform,
    protocol::{self, Reply, Request},
    setup::{self, Console},
    vault::{DataKey, Store},
};
use anyhow::{Context, Result, anyhow, ensure};
use clap::{CommandFactory, Parser, Subcommand};
use serde_json::json;
use std::{io::Write, path::PathBuf, process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Parser)]
#[command(version, about, disable_help_subcommand = true)]
pub struct Cli {
    /// Output a JSON result for commands
    #[arg(long, global = true)]
    pub json: bool,
    /// Absolute directory for the owner's vault
    #[arg(long, global = true)]
    vault_dir: Option<PathBuf>,
    /// Delegated agent socket
    #[arg(long, global = true, env = "KEYRUN_SOCKET")]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a vault and set its master password
    Init,
    /// Store a credential and define its allowed operations interactively
    Add { alias: String },
    /// Replace a credential's operation permissions interactively
    Policy { alias: String },
    /// Show aliases and named operations
    List,
    /// Start the broker and unlock the vault
    Unlock {
        /// Unlock using a data key previously saved in the native keychain
        #[arg(long)]
        keychain: bool,
    },
    /// Stop the broker and clear the session
    Lock,
    /// Show the broker session state
    Status,
    /// Remove a credential and any shortcuts that reference it
    Remove { alias: String },
    /// Replace a credential's secret values
    Rotate { alias: String },
    /// Configure maximum idle time and total session lifetime
    Settings {
        #[arg(long)]
        idle_seconds: u64,
        #[arg(long)]
        session_seconds: u64,
    },
    /// Grant restricted broker access to a separate local OS identity
    Isolate {
        #[arg(long, requires = "socket_dir", conflicts_with = "disable")]
        agent_uid: Option<u32>,
        #[arg(long, requires = "agent_uid", conflicts_with = "disable")]
        socket_dir: Option<PathBuf>,
        #[arg(long)]
        disable: bool,
    },
    /// Manage optional native keychain unlock
    Keychain {
        #[command(subcommand)]
        action: KeychainCommand,
    },
    /// Manage names for allowed operations
    Shortcut {
        #[command(subcommand)]
        action: ShortcutCommand,
    },
    /// Show recent redacted audit records
    Audit {
        #[arg(long, default_value_t = 25, value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: u16,
    },
    /// Review pending approval requests
    Approvals,
    /// Approve exactly one operation
    Approve { id: String },
    /// Deny a pending or approved operation
    Deny { id: String },
    /// Resume an operation after owner approval
    Resume { id: String },
    /// Preview a synthetic case from a bounded owner-approved contact read
    Capture {
        alias: String,
        #[arg(value_enum)]
        resource: CaptureResource,
        #[arg(long)]
        case: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check one known HubSpot contact from the owner terminal
    Check { alias: String },
    /// Request an allowed HTTP method and exact path
    Request {
        alias: String,
        #[arg(value_enum, ignore_case = true)]
        method: Method,
        path: String,
    },
    /// Run a named noninteractive SSH action
    Ssh {
        alias: String,
        #[arg(long)]
        action: String,
    },
    /// Run a named read-only PostgreSQL action
    Db {
        alias: String,
        #[arg(long)]
        action: String,
    },
    /// Authenticate through a configured HTTPS form
    Browser {
        #[command(subcommand)]
        action: BrowserCommand,
    },
    /// Run a configured named operation
    Run { name: String },
    /// Compare importer behavior using the bundled synthetic CRM case
    Demo {
        #[arg(value_enum)]
        scenario: DemoKind,
    },
    /// Validate and summarize an offline regression case directory
    Inspect { directory: PathBuf },
    /// Replay a local case in the Linux sandbox
    Test {
        directory: PathBuf,
        #[arg(long)]
        adapter: PathBuf,
        #[arg(long)]
        java_home: PathBuf,
    },
    /// Independently verify a pinned baseline and candidate in the Linux sandbox
    Verify {
        directory: PathBuf,
        #[arg(long)]
        reference: PathBuf,
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        #[arg(long)]
        java_home: PathBuf,
    },
    /// Print shell completions
    Completions { shell: clap_complete::Shell },
    #[command(name = "__broker", hide = true)]
    Broker,
}

#[derive(Subcommand)]
enum KeychainCommand {
    Enable,
    Disable,
}

#[derive(Subcommand)]
enum ShortcutCommand {
    Add { name: String },
    Remove { name: String },
}

#[derive(Subcommand)]
enum BrowserCommand {
    Login { alias: String },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum DemoKind {
    CrmSync,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum CaptureResource {
    Contacts,
}

impl Cli {
    pub fn run_offline(&self) -> Option<Result<()>> {
        match &self.command {
            Command::Demo {
                scenario: DemoKind::CrmSync,
            } => Some(cases::run_demo(self.json)),
            Command::Inspect { directory } => {
                Some(cases::inspect(directory).and_then(|reply| print(&reply, self.json)))
            }
            _ => None,
        }
    }

    pub fn broker_mode(&self) -> bool {
        matches!(self.command, Command::Broker)
    }

    pub async fn dispatch(self) -> Result<Option<Reply>> {
        if let Command::Test {
            directory,
            adapter,
            java_home,
        } = &self.command
        {
            return cases::run_replay(directory, adapter, java_home)
                .await
                .map(Some);
        }
        if let Command::Verify {
            directory,
            reference,
            baseline,
            candidate,
            java_home,
        } = &self.command
        {
            return cases::verify_replay(directory, reference, baseline, candidate, java_home)
                .await
                .map(Some);
        }
        if let Command::Completions { shell } = self.command {
            clap_complete::generate(
                shell,
                &mut Self::command(),
                "keyrun",
                &mut std::io::stdout(),
            );
            return Ok(None);
        }
        if self.socket.is_some() {
            ensure!(
                matches!(
                    self.command,
                    Command::Status
                        | Command::Request { .. }
                        | Command::Ssh { .. }
                        | Command::Db { .. }
                        | Command::Browser { .. }
                        | Command::Run { .. }
                        | Command::Resume { .. }
                ),
                "owner commands require the private control socket"
            );
        }
        let delegated = self.socket.is_some();
        let directory = if delegated {
            PathBuf::new()
        } else {
            platform::home(self.vault_dir)?
        };
        let store = Store { directory };
        let socket = match self.socket {
            Some(path) => path,
            None => platform::socket_path(&store.directory, "control.sock")?,
        };
        let socket = socket.as_path();
        let call = |request| async move {
            protocol::request(socket, delegated, &request)
                .await
                .context("broker connection failed")
        };
        let reply = match self.command {
            Command::Capture {
                alias,
                resource: CaptureResource::Contacts,
                case,
                output,
            } => capture_contacts(&store, &alias, case, output.as_deref()).await?,
            Command::Check { alias } => {
                setup::check_name(&alias)?;
                let _gate = store.gate()?;
                let token = hubspot_token(&store, &alias)?;
                let reference = setup::password("Known HubSpot contact ID (hidden)")?;
                hubspot::validate_reference(reference.read())?;
                ensure!(
                    Console::open()?.yes("Allow one read of this HubSpot contact? [y/N]")?,
                    "contact read cancelled"
                );
                audit::record(
                    &store.directory,
                    platform::uid(),
                    "hubspot_check",
                    Some(&alias),
                    "started",
                )?;
                let result = hubspot::check(&token, reference.read()).await;
                audit::record(
                    &store.directory,
                    platform::uid(),
                    "hubspot_check",
                    Some(&alias),
                    if result.ok { "completed" } else { "failed" },
                )?;
                result
            }
            Command::Broker => {
                broker::serve(store).await?;
                return Ok(None);
            }
            Command::Completions { .. }
            | Command::Demo { .. }
            | Command::Inspect { .. }
            | Command::Test { .. }
            | Command::Verify { .. } => {
                unreachable!()
            }
            Command::Init => {
                ensure!(!store.file().try_exists()?, "vault already exists");
                let password = setup::password("New master password")?;
                ensure!(
                    password.read().chars().count() >= 12,
                    "use a master password of at least 12 characters"
                );
                let confirmation = setup::password("Confirm master password")?;
                ensure!(
                    password.read() == confirmation.read(),
                    "master passwords did not match"
                );
                drop(confirmation);
                store.init(password.read())?;
                Reply::success("initialized")
            }
            Command::Unlock { keychain } => {
                if call(Request::Status {}).await?.ok {
                    Reply::success("unlocked")
                } else {
                    unlock(&store, keychain).await?
                }
            }
            Command::Status => {
                let reply = call(Request::Status {}).await?;
                if reply.code == "locked" {
                    if delegated || store.file().try_exists()? {
                        Reply::success("locked")
                    } else {
                        Reply::success("uninitialized")
                    }
                } else {
                    reply
                }
            }
            Command::Lock => {
                let reply = call(Request::Lock {}).await?;
                let locking = matches!(reply.code.as_str(), "locked" | "audit_unavailable");
                if locking && store.file().try_exists()? {
                    tokio::time::timeout(Duration::from_secs(4), async {
                        while store.gate().is_err() {
                            tokio::time::sleep(Duration::from_millis(30)).await;
                        }
                    })
                    .await
                    .context("broker did not finish locking")?;
                }
                if reply.code == "locked" {
                    Reply::success("locked")
                } else {
                    reply
                }
            }
            Command::List => {
                let reply = call(Request::List {}).await?;
                if reply.code == "locked" {
                    let (_, _, vault) = read_admin(&store)?;
                    Reply::data("listed", vault.listing())
                } else {
                    reply
                }
            }
            Command::Add { alias } => {
                setup::check_name(&alias)?;
                change(&store, "add", Some(&alias), |vault| {
                    ensure!(
                        !vault.credentials.contains_key(&alias),
                        "credential alias already exists"
                    );
                    ensure!(vault.credentials.len() < 128, "credential limit reached");
                    let credential = Console::open()?.credential()?;
                    vault.credentials.insert(alias.clone(), credential);
                    Ok(Reply::data("added", json!({ "alias": alias })))
                })?
            }
            Command::Policy { alias } => change(&store, "policy", Some(&alias), |vault| {
                let credential = vault
                    .credentials
                    .get_mut(&alias)
                    .context("unknown credential alias")?;
                Console::open()?.update_policy(credential)?;
                let mut shortcuts = std::mem::take(&mut vault.shortcuts);
                shortcuts.retain(|_, operation| operation.resolve(vault).is_some());
                vault.shortcuts = shortcuts;
                Ok(Reply::success("policy_updated"))
            })?,
            Command::Remove { alias } => change(&store, "remove", Some(&alias), |vault| {
                ensure!(
                    vault.credentials.remove(&alias).is_some(),
                    "unknown credential alias"
                );
                vault
                    .shortcuts
                    .retain(|_, operation| operation.alias() != alias);
                Ok(Reply::data("removed", json!({ "alias": alias })))
            })?,
            Command::Rotate { alias } => change(&store, "rotate", Some(&alias), |vault| {
                let credential = vault
                    .credentials
                    .get_mut(&alias)
                    .context("unknown credential alias")?;
                Console::open()?.rotate(&mut credential.provider)?;
                Ok(Reply::data("rotated", json!({ "alias": alias })))
            })?,
            Command::Settings {
                idle_seconds,
                session_seconds,
            } => {
                let session = SessionPolicy {
                    idle_seconds,
                    max_seconds: session_seconds,
                };
                session.validate()?;
                change(&store, "settings", None, |vault| {
                    vault.session = session;
                    Ok(Reply::success("settings_updated"))
                })?
            }
            Command::Isolate {
                agent_uid,
                socket_dir,
                disable,
            } => {
                if disable {
                    change(&store, "isolation", None, |vault| {
                        vault.delegate = None;
                        Ok(Reply::success("isolation_disabled"))
                    })?
                } else {
                    let uid =
                        agent_uid.context("pass --agent-uid and --socket-dir, or --disable")?;
                    let directory = socket_dir.context("pass --agent-uid and --socket-dir")?;
                    let path = platform::socket_path(&directory, "agent.sock")?;
                    ensure!(
                        platform::uid() != 0 && uid != 0 && uid != platform::uid(),
                        "the broker and agent must use separate non-root UIDs"
                    );
                    change(&store, "isolation", None, |vault| {
                        platform::owner_directory(&directory, true, true)?;
                        vault.delegate = Some(Delegate { uid, directory });
                        Ok(Reply::data(
                            "isolation_enabled",
                            json!({ "uid": uid, "socket": path }),
                        ))
                    })?
                }
            }
            Command::Keychain { action } => {
                tokio::task::spawn_blocking(move || configure_keychain(&store, action)).await??
            }
            Command::Shortcut {
                action: ShortcutCommand::Add { name },
            } => {
                setup::check_name(&name)?;
                change(&store, "shortcut_add", None, |vault| {
                    ensure!(
                        !vault.shortcuts.contains_key(&name),
                        "shortcut already exists"
                    );
                    ensure!(vault.shortcuts.len() < 128, "shortcut limit reached");
                    let operation = Console::open()?.shortcut(vault)?;
                    vault.shortcuts.insert(name, operation);
                    Ok(Reply::success("shortcut_added"))
                })?
            }
            Command::Shortcut {
                action: ShortcutCommand::Remove { name },
            } => change(&store, "shortcut_remove", None, |vault| {
                ensure!(vault.shortcuts.remove(&name).is_some(), "unknown shortcut");
                Ok(Reply::success("shortcut_removed"))
            })?,
            Command::Audit { limit } => {
                platform::owner_directory(&store.directory, false, false)?;
                Reply::data("audit", json!(audit::read(&store.directory, limit.into())?))
            }
            Command::Approvals => call(Request::Approvals {}).await?,
            Command::Approve { id } => call(Request::Approve { id }).await?,
            Command::Deny { id } => call(Request::Deny { id }).await?,
            Command::Resume { id } => call(Request::Resume { id }).await?,
            Command::Request {
                alias,
                method,
                path,
            } => {
                call(Request::Execute {
                    operation: Operation::Http {
                        alias,
                        method,
                        path,
                    },
                })
                .await?
            }
            Command::Ssh { alias, action } => {
                call(Request::Execute {
                    operation: Operation::Ssh { alias, action },
                })
                .await?
            }
            Command::Db { alias, action } => {
                call(Request::Execute {
                    operation: Operation::Db { alias, action },
                })
                .await?
            }
            Command::Browser {
                action: BrowserCommand::Login { alias },
            } => {
                call(Request::Execute {
                    operation: Operation::Browser { alias },
                })
                .await?
            }
            Command::Run { name } => call(Request::Run { name }).await?,
        };
        Ok(Some(reply))
    }
}

async fn capture_contacts(
    store: &Store,
    alias: &str,
    name: String,
    output: Option<&std::path::Path>,
) -> Result<Reply> {
    setup::check_name(alias)?;
    cases::validate_name(&name)?;
    if let Some(destination) = output {
        cases::release::validate_destination(destination)?;
    }
    let _gate = store.gate()?;
    let token = hubspot_token(store, alias)?;
    let selection =
        setup::password("One to four distinct HubSpot contact IDs, separated by spaces (hidden)")?;
    let records: Vec<_> = selection.read().split_ascii_whitespace().collect();
    ensure!(
        (1..=cases::MAX_CAPTURE_CONTACTS).contains(&records.len())
            && records
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == records.len(),
        "select one to four distinct contacts"
    );
    for reference in &records {
        hubspot::validate_reference(reference)?;
    }
    let mut console = Console::open()?;
    ensure!(
        console.yes("Expect one row per account and contact after each of two syncs? [y/N]")?,
        "capture cancelled"
    );
    let sync = console
        .ask("Sync where the contact was missing (1 or 2)")?
        .parse()
        .context("enter sync 1 or 2")?;
    ensure!((1..=2).contains(&sync), "enter sync 1 or 2");
    let failure = match console.ask("Failure report (exact or count)")?.as_str() {
        "exact" => {
            let number: usize = console
                .ask("Position of the missing record in your selection (starting at 1)")?
                .parse()
                .context("invalid record position")?;
            ensure!(
                (1..=records.len()).contains(&number),
                "missing record position is out of range"
            );
            cases::FailureReport::Confirmed {
                sync,
                position: number - 1,
            }
        }
        "count" => {
            let count = console
                .ask("Number of missing records")?
                .parse()
                .context("invalid missing record count")?;
            ensure!(
                (1..=records.len()).contains(&count),
                "missing record count is out of range"
            );
            cases::FailureReport::Count { sync, count }
        }
        _ => return Err(anyhow!("choose exact or count")),
    };
    ensure!(
        console.yes(&format!(
            "Read {} HubSpot contacts, keeping only phone equality? [y/N]",
            records.len()
        ))?,
        "capture cancelled"
    );
    audit::record(
        &store.directory,
        platform::uid(),
        "hubspot_capture",
        Some(alias),
        "started",
    )?;
    let phones = hubspot::capture_phones(&token, &records).await;
    drop(token);
    drop(selection);
    let phones = match phones {
        Ok(phones) => phones,
        Err(error) => {
            audit::record(
                &store.directory,
                platform::uid(),
                "hubspot_capture",
                Some(alias),
                "failed",
            )?;
            return Err(error);
        }
    };
    let draft = cases::transform_capture(name, &phones, failure)?;
    drop(phones);
    console.show_case(draft.documents())?;
    audit::record(
        &store.directory,
        platform::uid(),
        "hubspot_capture",
        Some(alias),
        "previewed",
    )?;
    let Some(destination) = output else {
        return Ok(Reply::success("capture_previewed"));
    };
    if !console.yes("Release these exact files to the selected directory? [y/N]")? {
        audit::record(
            &store.directory,
            platform::uid(),
            "hubspot_capture",
            Some(alias),
            "cancelled",
        )?;
        return Ok(Reply::success("release_cancelled"));
    }
    audit::record(
        &store.directory,
        platform::uid(),
        "hubspot_capture",
        Some(alias),
        "release_approved",
    )?;
    cases::release::write(&draft, destination)?;
    audit::record(
        &store.directory,
        platform::uid(),
        "hubspot_capture",
        Some(alias),
        "released",
    )
    .context("case released, but the completion audit record could not be written")?;
    Ok(Reply::success("case_released"))
}

fn hubspot_token(store: &Store, alias: &str) -> Result<crate::model::Secret> {
    let (_, _, mut vault) = read_admin(store)?;
    let credential = vault
        .credentials
        .remove(alias)
        .context("unknown credential alias")?;
    let Provider::Hubspot { token } = credential.provider else {
        return Err(anyhow!("choose a dedicated HubSpot contacts credential"));
    };
    Ok(token)
}

fn read_admin(store: &Store) -> Result<(crate::vault::Envelope, DataKey, Vault)> {
    let envelope = store.read()?;
    let password = setup::password("Master password")?;
    let key = envelope.key_from_password(password.read())?;
    drop(password);
    let vault = envelope.open(&key)?;
    Ok((envelope, key, vault))
}

fn change(
    store: &Store,
    event: &'static str,
    alias: Option<&str>,
    operation: impl FnOnce(&mut Vault) -> Result<Reply>,
) -> Result<Reply> {
    let _gate = store.gate()?;
    let (envelope, key, mut vault) = read_admin(store)?;
    let reply = operation(&mut vault)?;
    audit::record(&store.directory, platform::uid(), event, alias, "started")
        .context("audit record could not be written")?;
    store.save(&envelope, &key, &vault)?;
    audit::record(&store.directory, platform::uid(), event, alias, "completed")
        .context("change saved, but audit completion could not be written")?;
    Ok(reply)
}

fn configure_keychain(store: &Store, action: KeychainCommand) -> Result<Reply> {
    let _gate = store.gate()?;
    let (envelope, key, _) = read_admin(store)?;
    audit::record(
        &store.directory,
        platform::uid(),
        "keychain",
        None,
        "started",
    )?;
    let code = match action {
        KeychainCommand::Enable => {
            envelope.save_to_keychain(&key)?;
            "keychain_enabled"
        }
        KeychainCommand::Disable => {
            envelope.remove_from_keychain()?;
            "keychain_disabled"
        }
    };
    audit::record(
        &store.directory,
        platform::uid(),
        "keychain",
        None,
        "completed",
    )
    .context("keychain changed, but audit completion could not be written")?;
    Ok(Reply::success(code))
}

async fn unlock(store: &Store, keychain: bool) -> Result<Reply> {
    let envelope = store.read()?;
    let key = if keychain {
        tokio::task::spawn_blocking(move || envelope.key_from_keychain()).await??
    } else {
        let password = setup::password("Master password")?;
        envelope.key_from_password(password.read())?
    };
    let mut child = tokio::process::Command::new(std::env::current_exe()?)
        .arg("--vault-dir")
        .arg(&store.directory)
        .arg("__broker")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("could not launch the Keyrun broker")?;
    let mut pipe = child.stdin.take().context("broker key pipe unavailable")?;
    let mut output = child
        .stdout
        .take()
        .context("broker readiness pipe unavailable")?;
    let mut ready = [0; 6];
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        pipe.write_all(&key[..]).await?;
        drop(key);
        drop(pipe);
        output.read_exact(&mut ready).await
    })
    .await;
    if !matches!(result, Ok(Ok(_))) || &ready != b"ready\n" {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(anyhow!(
            "broker could not start; check vault, audit and socket permissions, or wait for a concurrent unlock"
        ));
    }
    Ok(Reply::success("unlocked"))
}

pub fn print(reply: &Reply, json_output: bool) -> Result<()> {
    let mut out = std::io::stdout().lock();
    if json_output {
        serde_json::to_writer(&mut out, reply)?;
        writeln!(out)?;
    } else {
        let message = match reply.code.as_str() {
            "case_validated" => "Case validated. Replay evidence is separate.".into(),
            "permission_denied" => "Operation denied by policy".into(),
            "approval_required" => "Owner approval required".into(),
            "operation_failed" => "Authorized operation failed".into(),
            "operation_timed_out" => "Authorized operation timed out".into(),
            "locked" if !reply.ok => {
                "Vault is locked. The vault owner can run keyrun unlock.".into()
            }
            code => code.replace('_', " "),
        };
        writeln!(out, "{message}")?;
        if let Some(data) = &reply.data {
            serde_json::to_writer_pretty(&mut out, data)?;
            writeln!(out)?;
        }
    }
    Ok(())
}
