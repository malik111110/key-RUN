use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use std::collections::BTreeMap;
use url::Url;

pub struct Secret(pub SecretString);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(SecretString::from(value))
    }

    pub fn read(&self) -> &str {
        self.0.expose_secret()
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = zeroize::Zeroizing::new(STANDARD.encode(self.read()));
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = <&str>::deserialize(deserializer)?;
        let decoded = zeroize::Zeroizing::new(
            STANDARD
                .decode(encoded)
                .map_err(|_| D::Error::custom("invalid secret encoding"))?,
        );
        let value =
            std::str::from_utf8(&decoded).map_err(|_| D::Error::custom("invalid secret text"))?;
        Ok(Self::new(value.to_owned()))
    }
}

#[derive(Serialize, Deserialize)]
pub struct Vault {
    pub credentials: BTreeMap<String, Credential>,
    pub shortcuts: BTreeMap<String, Operation>,
    pub session: SessionPolicy,
    pub delegate: Option<Delegate>,
}

impl Default for Vault {
    fn default() -> Self {
        Self {
            credentials: BTreeMap::new(),
            shortcuts: BTreeMap::new(),
            session: SessionPolicy {
                idle_seconds: 300,
                max_seconds: 3600,
            },
            delegate: None,
        }
    }
}

impl Vault {
    pub fn listing(&self) -> serde_json::Value {
        let credentials: Vec<_> = self.credentials.iter().map(|(alias, credential)| serde_json::json!({
            "alias": alias, "kind": credential.provider.kind(), "approval": credential.approval,
        })).collect();
        let shortcuts: Vec<_> = self.shortcuts.keys().collect();
        serde_json::json!({ "credentials": credentials, "shortcuts": shortcuts })
    }
}

#[derive(Serialize, Deserialize)]
pub struct SessionPolicy {
    pub idle_seconds: u64,
    pub max_seconds: u64,
}

impl SessionPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=86_400).contains(&self.max_seconds),
            "session duration must be between 1 and 86400 seconds"
        );
        ensure!(
            (1..=self.max_seconds).contains(&self.idle_seconds),
            "idle timeout must be between 1 second and the session duration"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub struct Delegate {
    pub uid: u32,
    pub directory: std::path::PathBuf,
}

#[derive(Serialize, Deserialize)]
pub struct Credential {
    pub approval: bool,
    pub provider: Provider,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Provider {
    Hubspot {
        token: Secret,
    },
    Http {
        origin: String,
        ca: Option<String>,
        auth: HttpAuth,
        routes: Vec<Route>,
    },
    Ssh {
        host: String,
        port: u16,
        fingerprint: String,
        auth: SshAuth,
        actions: BTreeMap<String, String>,
    },
    Db {
        host: String,
        port: u16,
        database: String,
        ca: Option<String>,
        login: Login,
        actions: BTreeMap<String, String>,
    },
    Browser {
        origin: String,
        ca: Option<String>,
        login: Login,
        page: String,
        submit: String,
        verify: String,
        username_field: String,
        password_field: String,
        csrf_field: Option<String>,
        session_cookie: String,
    },
}

impl Provider {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Hubspot { .. } => "hubspot",
            Self::Http { .. } => "http",
            Self::Ssh { .. } => "ssh",
            Self::Db { .. } => "db",
            Self::Browser { .. } => "browser",
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Login {
    pub username: Secret,
    pub password: Secret,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HttpAuth {
    Bearer { token: Secret },
    ApiKey { header: String, token: Secret },
    Basic { login: Login },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SshAuth {
    Password {
        login: Login,
    },
    Key {
        username: Secret,
        private_key: Secret,
        passphrase: Option<Secret>,
    },
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct Route {
    pub method: Method,
    pub path: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "UPPERCASE")]
#[value(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Http {
        alias: String,
        method: Method,
        path: String,
    },
    Ssh {
        alias: String,
        action: String,
    },
    Db {
        alias: String,
        action: String,
    },
    Browser {
        alias: String,
    },
}

impl Operation {
    pub fn alias(&self) -> &str {
        match self {
            Self::Http { alias, .. }
            | Self::Ssh { alias, .. }
            | Self::Db { alias, .. }
            | Self::Browser { alias } => alias,
        }
    }

    pub fn resolve<'a>(&self, vault: &'a Vault) -> Option<&'a Credential> {
        let credential = vault.credentials.get(self.alias())?;
        let allowed = match (self, &credential.provider) {
            (Self::Http { method, path, .. }, Provider::Http { routes, .. }) => {
                path_is_valid(path)
                    && routes
                        .iter()
                        .any(|route| route.method == *method && route.path == *path)
            }
            (Self::Ssh { action, .. }, Provider::Ssh { actions, .. })
            | (Self::Db { action, .. }, Provider::Db { actions, .. }) => {
                actions.contains_key(action)
            }
            (Self::Browser { .. }, Provider::Browser { .. }) => true,
            _ => false,
        };
        allowed.then_some(credential)
    }

    pub fn description(&self, provider: &Provider) -> String {
        match (self, provider) {
            (Self::Http { method, path, .. }, Provider::Http { origin, .. }) => {
                format!("{} {origin}{path}", method.as_str())
            }
            (
                Self::Ssh { action, .. },
                Provider::Ssh {
                    host,
                    port,
                    actions,
                    ..
                },
            ) => format!("SSH {host}:{port}, {action}: {}", actions[action]),
            (
                Self::Db { action, .. },
                Provider::Db {
                    host,
                    port,
                    database,
                    actions,
                    ..
                },
            ) => format!(
                "PostgreSQL {host}:{port}/{database}, {action}: {}",
                actions[action]
            ),
            (
                Self::Browser { .. },
                Provider::Browser {
                    origin,
                    submit,
                    verify,
                    ..
                },
            ) => format!("Form POST {origin}{submit}, verify GET {origin}{verify}"),
            _ => "Unavailable".into(),
        }
    }
}

pub fn name_is_valid(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

pub fn path_is_valid(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 1024
        && !path.contains("//")
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~')
        })
        && !path.split('/').any(|segment| matches!(segment, "." | ".."))
}

pub fn normalize_origin(value: &str) -> Result<String> {
    let url = Url::parse(value).map_err(|_| anyhow::anyhow!("enter a valid HTTPS origin"))?;
    ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.port() != Some(0)
            && url.path() == "/"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && !value.contains(['@', '%', '\\'])
            && !value.chars().any(char::is_control),
        "enter an HTTPS origin with no credentials, path, query, or fragment"
    );
    Ok(url.origin().ascii_serialization())
}

pub fn host_is_valid(value: &str) -> bool {
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub fn field_is_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}
