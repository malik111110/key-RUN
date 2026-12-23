use crate::{
    audit, executor,
    model::{Operation, Vault},
    platform,
    protocol::{self, Reply, Request},
    vault::{self, DataKey, Store},
};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{
    collections::{BTreeMap, btree_map::Entry},
    fs,
    io::{Read, Write},
    os::{fd::FromRawFd, unix::fs::PermissionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::{Mutex, Notify, Semaphore, watch},
    task::JoinSet,
    time::{Instant, MissedTickBehavior},
};

const APPROVAL_TTL: Duration = Duration::from_secs(120);
const MAX_APPROVALS: usize = 16;
const MAX_CONNECTIONS: usize = 32;
const MAX_EXECUTIONS: usize = 8;

struct Socket {
    path: PathBuf,
    listener: UnixListener,
}

impl Socket {
    fn bind(path: PathBuf, mode: u32) -> Result<Self> {
        platform::cleanup_socket(&path)?;
        let listener = UnixListener::bind(&path).context("could not bind broker socket")?;
        let socket = Self { path, listener };
        fs::set_permissions(&socket.path, fs::Permissions::from_mode(mode))
            .context("could not set broker socket permissions")?;
        Ok(socket)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = platform::cleanup_socket(&self.path);
    }
}

struct Approval {
    uid: u32,
    operation: Operation,
    expires: Instant,
    approved: bool,
}

struct Session {
    started: Instant,
    last_used: Instant,
    closing: bool,
    approvals: BTreeMap<String, Approval>,
}

struct Broker {
    vault: Vault,
    directory: PathBuf,
    state: Mutex<Session>,
    stop: Notify,
    closing: watch::Sender<bool>,
    executions: Semaphore,
}

impl Broker {
    fn deadline(&self, state: &Session) -> Instant {
        (state.last_used + Duration::from_secs(self.vault.session.idle_seconds))
            .min(state.started + Duration::from_secs(self.vault.session.max_seconds))
    }

    fn audit(
        &self,
        uid: u32,
        event: &'static str,
        alias: Option<&str>,
        outcome: &'static str,
    ) -> Result<()> {
        audit::record(&self.directory, uid, event, alias, outcome)
    }

    async fn dispatch(&self, request: Request, uid: u32, delegated: bool) -> (Reply, bool) {
        let mut state = self.state.lock().await;
        let now = Instant::now();
        if state.closing || now >= self.deadline(&state) {
            return (Reply::error("locked"), false);
        }
        if delegated && request.owner_only() {
            let reply = if self.audit(uid, "owner_request", None, "denied").is_ok() {
                Reply::error("permission_denied")
            } else {
                Reply::error("audit_unavailable")
            };
            return (reply, false);
        }
        state.approvals.retain(|_, approval| approval.expires > now);
        let (operation, approval_id) = match request {
            Request::Status {} => {
                return (
                    Reply::data(
                        "unlocked",
                        json!({
                            "idle_seconds": self.vault.session.idle_seconds,
                            "expires_in_seconds": self.deadline(&state).saturating_duration_since(now).as_secs(),
                            "isolated_access": self.vault.delegate.is_some(),
                        }),
                    ),
                    false,
                );
            }
            Request::List {} => return (Reply::data("listed", self.vault.listing()), false),
            Request::Lock {} => {
                state.closing = true;
                self.closing.send_replace(true);
                let result = self.audit(uid, "session", None, "locked");
                let reply = if result.is_ok() {
                    Reply::success("locked")
                } else {
                    Reply::error("audit_unavailable")
                };
                return (reply, true);
            }
            Request::Approvals {} => {
                let approvals: Vec<_> = state.approvals.iter().filter_map(|(id, entry)| {
                    let credential = entry.operation.resolve(&self.vault)?;
                    Some(json!({
                        "id": id, "uid": entry.uid, "alias": entry.operation.alias(), "approved": entry.approved,
                        "operation": entry.operation.description(&credential.provider),
                        "expires_in_seconds": entry.expires.saturating_duration_since(now).as_secs(),
                    }))
                }).collect();
                return (Reply::data("approvals", json!(approvals)), false);
            }
            Request::Approve { ref id } | Request::Deny { ref id } => {
                let approve = matches!(request, Request::Approve { .. });
                let Some(entry) = state.approvals.get_mut(id) else {
                    return (Reply::error("approval_unavailable"), false);
                };
                if approve && entry.approved {
                    return (Reply::error("approval_unavailable"), false);
                }
                let outcome = if approve { "approved" } else { "denied" };
                if self
                    .audit(uid, "approval", Some(entry.operation.alias()), outcome)
                    .is_err()
                {
                    return (Reply::error("audit_unavailable"), false);
                }
                if approve {
                    entry.approved = true;
                } else {
                    state.approvals.remove(id);
                }
                return (Reply::success(outcome), false);
            }
            Request::Execute { operation } => (operation, None),
            Request::Run { name } => {
                let Some(operation) = self.vault.shortcuts.get(&name) else {
                    return (self.denied(uid), false);
                };
                (operation.clone(), None)
            }
            Request::Resume { id } => {
                let Some(entry) = state.approvals.get(&id).filter(|entry| entry.uid == uid) else {
                    return (Reply::error("approval_unavailable"), false);
                };
                if !entry.approved {
                    return (pending(&id), false);
                }
                (entry.operation.clone(), Some(id))
            }
        };
        let Some(credential) = operation.resolve(&self.vault) else {
            return (self.denied(uid), false);
        };
        if credential.approval && approval_id.is_none() {
            if state.approvals.len() >= MAX_APPROVALS {
                return (Reply::error("approval_queue_full"), false);
            }
            let mut bytes = [0; 16];
            if vault::random(&mut bytes).is_err() {
                return (Reply::error("broker_error"), false);
            }
            let id = vault::hex(&bytes);
            if self
                .audit(uid, "approval", Some(operation.alias()), "requested")
                .is_err()
            {
                return (Reply::error("audit_unavailable"), false);
            }
            if let Entry::Vacant(entry) = state.approvals.entry(id.clone()) {
                entry.insert(Approval {
                    uid,
                    operation,
                    expires: now + APPROVAL_TTL,
                    approved: false,
                });
            } else {
                return (Reply::error("broker_error"), false);
            }
            state.last_used = now;
            return (pending(&id), false);
        }
        let Ok(_permit) = self.executions.try_acquire() else {
            return (Reply::error("busy"), false);
        };
        if self
            .audit(uid, "execution", Some(operation.alias()), "started")
            .is_err()
        {
            return (Reply::error("audit_unavailable"), false);
        }
        if let Some(id) = approval_id {
            state.approvals.remove(&id);
        }
        if Instant::now() >= self.deadline(&state) {
            return (Reply::error("locked"), false);
        }
        state.last_used = now;
        let mut closing = self.closing.subscribe();
        drop(state);
        let reply = tokio::select! {
            biased;
            _ = closing.wait_for(|closed| *closed) => Reply::error("locked"),
            reply = executor::execute(&operation, &credential.provider) => reply,
        };
        let state = self.state.lock().await;
        if state.closing || Instant::now() >= self.deadline(&state) {
            return (Reply::error("locked"), false);
        }
        let outcome = if reply.ok { "completed" } else { "failed" };
        if self
            .audit(uid, "execution", Some(operation.alias()), outcome)
            .is_err()
        {
            return (Reply::error("audit_unavailable"), false);
        }
        (reply, false)
    }

    fn denied(&self, uid: u32) -> Reply {
        if self.audit(uid, "execution", None, "denied").is_err() {
            Reply::error("audit_unavailable")
        } else {
            Reply::error("permission_denied")
        }
    }

    async fn handle(&self, mut stream: UnixStream, uid: u32, delegated: bool) {
        let request = tokio::time::timeout(
            protocol::IO_TIME,
            protocol::read(&mut stream, protocol::MAX_REQUEST),
        )
        .await;
        let (reply, stop) = match request {
            Ok(Ok(request)) => self.dispatch(request, uid, delegated).await,
            Ok(Err(_)) => (Reply::error("invalid_request"), false),
            Err(_) => return,
        };
        let _ = tokio::time::timeout(
            protocol::IO_TIME,
            protocol::write(&mut stream, &reply, protocol::MAX_REPLY),
        )
        .await;
        if stop {
            self.stop.notify_one();
        }
    }
}

fn pending(id: &str) -> Reply {
    Reply {
        ok: false,
        code: "approval_required".into(),
        data: Some(json!({ "id": id })),
    }
}

pub async fn serve(store: Store) -> Result<()> {
    platform::detach()?;
    let mut key = DataKey::new([0; 32]);
    {
        // Only the detached child owns this end of the anonymous bootstrap pipe.
        let mut pipe = unsafe { fs::File::from_raw_fd(libc::STDIN_FILENO) };
        pipe.read_exact(&mut key[..])
            .context("broker key pipe unavailable")?;
    }
    let _gate = store.gate()?;
    let vault = store.read()?.open(&key)?;
    drop(key);
    let control = Socket::bind(
        platform::socket_path(&store.directory, "control.sock")?,
        0o600,
    )?;
    let delegate = if let Some(delegate) = &vault.delegate {
        ensure!(
            delegate.uid != 0 && delegate.uid != platform::uid(),
            "delegation requires a separate non-root UID"
        );
        platform::owner_directory(&delegate.directory, true, false)?;
        Some((
            Socket::bind(
                platform::socket_path(&delegate.directory, "agent.sock")?,
                0o666,
            )?,
            delegate.uid,
        ))
    } else {
        None
    };
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let now = Instant::now();
    let broker = Arc::new(Broker {
        vault,
        directory: store.directory,
        state: Mutex::new(Session {
            started: now,
            last_used: now,
            closing: false,
            approvals: BTreeMap::new(),
        }),
        stop: Notify::new(),
        closing: watch::channel(false).0,
        executions: Semaphore::new(MAX_EXECUTIONS),
    });
    broker.audit(platform::uid(), "session", None, "unlocked")?;
    {
        let mut out = std::io::stdout().lock();
        out.write_all(b"ready\n")?;
        out.flush()?;
    }
    let control_slots = Arc::new(Semaphore::new(MAX_CONNECTIONS / 2));
    let delegate_slots = Arc::new(Semaphore::new(MAX_CONNECTIONS / 2));
    let mut tasks = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        let (connection, uid, delegated, slots) = tokio::select! {
            biased;
            _ = broker.stop.notified() => break,
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = tick.tick() => {
                let state = broker.state.lock().await;
                if !state.closing && Instant::now() >= broker.deadline(&state) {
                    let _ = broker.audit(platform::uid(), "session", None, "expired");
                    break;
                }
                continue;
            }
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
            result = control.listener.accept() => (result, platform::uid(), false, &control_slots),
            result = accept_delegated(delegate.as_ref()) => (result.0, result.1, true, &delegate_slots),
        };
        let (stream, _) = connection.context("could not accept broker connection")?;
        if !stream.peer_cred().is_ok_and(|peer| peer.uid() == uid) {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let broker = broker.clone();
        tasks.spawn(async move {
            let _permit = permit;
            broker.handle(stream, uid, delegated).await;
        });
    }
    broker.closing.send_replace(true);
    drop(control);
    drop(delegate);
    tasks.shutdown().await;
    Ok(())
}

async fn accept_delegated(
    socket: Option<&(Socket, u32)>,
) -> (
    std::io::Result<(UnixStream, tokio::net::unix::SocketAddr)>,
    u32,
) {
    match socket {
        Some((socket, uid)) => (socket.listener.accept().await, *uid),
        None => std::future::pending().await,
    }
}
