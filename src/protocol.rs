use crate::{model::Operation, platform};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{io, path::Path, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
};

pub const IO_TIME: Duration = Duration::from_secs(2);
const CLIENT_TIME: Duration = Duration::from_secs(25);
pub const MAX_REQUEST: usize = 16 * 1024;
pub const MAX_REPLY: usize = 128 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status {},
    List {},
    Lock {},
    Approvals {},
    Approve { id: String },
    Deny { id: String },
    Execute { operation: Operation },
    Run { name: String },
    Resume { id: String },
}

impl Request {
    pub fn owner_only(&self) -> bool {
        matches!(
            self,
            Self::List {}
                | Self::Lock {}
                | Self::Approvals {}
                | Self::Approve { .. }
                | Self::Deny { .. }
        )
    }
}

#[derive(Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl Reply {
    pub fn success(code: &str) -> Self {
        Self {
            ok: true,
            code: code.into(),
            data: None,
        }
    }

    pub fn error(code: &str) -> Self {
        Self {
            ok: false,
            code: code.into(),
            data: None,
        }
    }

    pub fn data(code: &str, value: Value) -> Self {
        Self {
            ok: true,
            code: code.into(),
            data: Some(value),
        }
    }
}

pub async fn read<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> Result<T> {
    let length = stream.read_u32().await? as usize;
    ensure!((2..=limit).contains(&length), "invalid IPC frame length");
    let mut frame = vec![0; length];
    stream.read_exact(&mut frame).await?;
    Ok(serde_json::from_slice(&frame)?)
}

pub async fn write(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &impl Serialize,
    limit: usize,
) -> Result<()> {
    let frame = serde_json::to_vec(value)?;
    ensure!(frame.len() <= limit, "IPC frame exceeds size limit");
    stream.write_u32(frame.len() as u32).await?;
    stream.write_all(&frame).await?;
    Ok(())
}

pub async fn request(socket: &Path, delegated: bool, value: &Request) -> Result<Reply> {
    let result = tokio::time::timeout(IO_TIME, UnixStream::connect(socket)).await?;
    let mut stream = match result {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(Reply::error("locked"));
        }
        Err(error) => return Err(error.into()),
    };
    let expected = if delegated {
        platform::delegated_socket_owner(socket)?
    } else {
        platform::owner_directory(
            socket.parent().expect("control socket parent"),
            false,
            false,
        )?;
        platform::uid()
    };
    ensure!(
        stream.peer_cred()?.uid() == expected,
        "broker identity verification failed"
    );
    tokio::time::timeout(IO_TIME, write(&mut stream, value, MAX_REQUEST)).await??;
    let reply = tokio::time::timeout(CLIENT_TIME, read(&mut stream, MAX_REPLY)).await??;
    Ok(reply)
}
