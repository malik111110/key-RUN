use crate::{
    executor,
    model::{self, Credential, HttpAuth, Login, Method, Provider, Route, Secret, SshAuth},
    platform,
};
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

pub fn password(label: &str) -> Result<Secret> {
    hidden(label, false).map(|value| value.expect("required input"))
}

fn hidden(label: &str, optional: bool) -> Result<Option<Secret>> {
    let value = Secret::new(
        rpassword::prompt_password(format!("{label}: "))
            .context("an owner-controlled terminal is required")?,
    );
    ensure!(
        value.read().len() <= 16 * 1024 && !value.read().contains('\0'),
        "invalid secret length or content"
    );
    if value.read().is_empty() {
        ensure!(optional, "a value is required");
        return Ok(None);
    }
    Ok(Some(value))
}

pub struct Console(BufReader<File>);

impl Console {
    pub fn open() -> Result<Self> {
        Ok(Self(BufReader::new(
            OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .context("an owner-controlled terminal is required")?,
        )))
    }

    pub fn show_case(&mut self, documents: [(&str, &[u8]); 4]) -> Result<()> {
        writeln!(
            self.0.get_mut(),
            "Preview of the transformed case. Shared values and identities remain visible as relationships."
        )?;
        for (name, bytes) in documents {
            writeln!(self.0.get_mut(), "\n{name}")?;
            self.0.get_mut().write_all(bytes)?;
        }
        self.0.get_mut().flush()?;
        Ok(())
    }

    pub fn ask(&mut self, label: &str) -> Result<String> {
        write!(self.0.get_mut(), "{label}: ")?;
        self.0.get_mut().flush()?;
        let mut input = String::new();
        self.0.by_ref().take(4097).read_line(&mut input)?;
        ensure!(
            input.ends_with('\n') && input.len() <= 4096,
            "input interrupted or too long"
        );
        let answer = input.trim();
        ensure!(
            !answer.chars().any(char::is_control),
            "control characters are not accepted"
        );
        Ok(answer.to_owned())
    }

    fn choice(&mut self, label: &str, allowed: &[&str]) -> Result<String> {
        loop {
            let answer = self.ask(label)?;
            if allowed.contains(&answer.as_str()) {
                return Ok(answer);
            }
            writeln!(self.0.get_mut(), "Choose {}.", allowed.join(", "))?;
        }
    }

    pub fn yes(&mut self, label: &str) -> Result<bool> {
        Ok(self
            .choice(label, &["", "n", "N", "y", "Y"])?
            .eq_ignore_ascii_case("y"))
    }

    fn name(&mut self, label: &str) -> Result<String> {
        let name = self.ask(label)?;
        check_name(&name)?;
        Ok(name)
    }

    fn origin(&mut self) -> Result<String> {
        model::normalize_origin(&self.ask("HTTPS origin (example https://api.github.com)")?)
    }

    fn host(&mut self) -> Result<String> {
        let host = self.ask("Server hostname or IP address")?;
        ensure!(
            model::host_is_valid(&host),
            "invalid hostname or IP address"
        );
        Ok(host)
    }

    fn port(&mut self, default: u16) -> Result<u16> {
        let raw = self.ask(&format!("Port [{default}]"))?;
        let port = if raw.is_empty() {
            default
        } else {
            raw.parse().context("invalid port")?
        };
        ensure!(port != 0, "invalid port");
        Ok(port)
    }

    fn path(&mut self, label: &str) -> Result<String> {
        let path = self.ask(label)?;
        ensure!(
            model::path_is_valid(&path),
            "enter an exact path beginning with / without query, fragment, or escapes"
        );
        Ok(path)
    }

    fn field(&mut self, label: &str, optional: bool) -> Result<String> {
        let value = self.ask(label)?;
        ensure!(
            (optional && value.is_empty()) || model::field_is_valid(&value),
            "invalid field name"
        );
        Ok(value)
    }

    fn import_ca(&mut self) -> Result<Option<String>> {
        let path = self.ask("Private CA certificate PEM file (blank for built-in public roots)")?;
        if path.is_empty() {
            return Ok(None);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(expand_path(&path)?)?;
        ensure!(file.metadata()?.is_file(), "CA path must be a regular file");
        let mut pem = String::new();
        file.take(131_073).read_to_string(&mut pem)?;
        ensure!(
            pem.len() <= 131_072 && !pem.contains("PRIVATE KEY"),
            "invalid CA file"
        );
        executor::roots(Some(&pem)).context("invalid CA certificate bundle")?;
        Ok(Some(pem))
    }

    fn http_auth(&mut self) -> Result<HttpAuth> {
        match self
            .choice(
                "Authentication (bearer, api-key, basic)",
                &["bearer", "api-key", "basic"],
            )?
            .as_str()
        {
            "basic" => Ok(HttpAuth::Basic {
                login: basic_login()?,
            }),
            "api-key" => {
                let header = self.choice(
                    "API-key header (x-api-key, api-key, private-token)",
                    &["x-api-key", "api-key", "private-token"],
                )?;
                Ok(HttpAuth::ApiKey {
                    header,
                    token: http_token("API key")?,
                })
            }
            _ => Ok(HttpAuth::Bearer {
                token: http_token("Bearer token")?,
            }),
        }
    }

    fn ssh_key(&mut self) -> Result<SshAuth> {
        let username = password("SSH username (hidden)")?;
        let path = expand_path(&self.ask("Private key file (owner only, e.g. mode 0600)")?)?;
        let bytes = platform::read_private(&path, 64 * 1024)
            .context("could not open private SSH key file")?;
        let private_key = Secret::new(
            std::str::from_utf8(&bytes)
                .context("expected a text SSH private key")?
                .to_owned(),
        );
        let passphrase = hidden("SSH key passphrase (blank if unencrypted)", true)?;
        ensure!(
            executor::validate_ssh_key(private_key.read(), passphrase.as_ref().map(Secret::read)),
            "could not read the SSH private key with that passphrase"
        );
        Ok(SshAuth::Key {
            username,
            private_key,
            passphrase,
        })
    }

    fn routes(&mut self) -> Result<Vec<Route>> {
        let mut routes = Vec::new();
        loop {
            let method =
                self.ask("HTTP method (GET, HEAD, POST, PUT, PATCH, DELETE; blank to finish)")?;
            if method.is_empty() {
                break;
            }
            let method = Method::from_str(&method, true)
                .map_err(|_| anyhow::anyhow!("unsupported HTTP method"))?;
            let route = Route {
                method,
                path: self.path("Exact HTTP path")?,
            };
            ensure!(!routes.contains(&route), "this route is already configured");
            routes.push(route);
            ensure!(routes.len() <= 64, "too many HTTP routes");
        }
        ensure!(!routes.is_empty(), "configure at least one allowed route");
        Ok(routes)
    }

    fn actions(&mut self, instruction: &str) -> Result<BTreeMap<String, String>> {
        let mut actions = BTreeMap::new();
        loop {
            let name = self.ask("Action name (blank to finish)")?;
            if name.is_empty() {
                break;
            }
            check_name(&name)?;
            let operation = self.ask(instruction)?;
            ensure!(
                !operation.is_empty() && operation.len() <= 2048,
                "action must contain 1 to 2048 bytes"
            );
            ensure!(
                actions.insert(name, operation).is_none(),
                "this action is already configured"
            );
            ensure!(actions.len() <= 64, "too many actions");
        }
        ensure!(!actions.is_empty(), "configure at least one action");
        Ok(actions)
    }

    pub fn credential(&mut self) -> Result<Credential> {
        let kind = self.choice(
            "Credential type (http, ssh, db, browser, hubspot)",
            &["http", "ssh", "db", "browser", "hubspot"],
        )?;
        if kind == "hubspot" {
            return Ok(Credential {
                approval: true,
                provider: Provider::Hubspot {
                    token: http_token("HubSpot contacts token")?,
                },
            });
        }
        let approval = self.yes("Require owner approval for every operation? [y/N]")?;
        let provider = match kind.as_str() {
            "http" => Provider::Http {
                origin: self.origin()?,
                ca: self.import_ca()?,
                routes: self.routes()?,
                auth: self.http_auth()?,
            },
            "ssh" => {
                let host = self.host()?;
                let port = self.port(22)?;
                let fingerprint = self.ask("Trusted SSH host key fingerprint (SHA256:...)")?;
                let pin: russh::keys::ssh_key::Fingerprint = fingerprint
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid SSH fingerprint"))?;
                ensure!(
                    fingerprint.starts_with("SHA256:") && pin.to_string() == fingerprint,
                    "use the canonical SHA256 fingerprint"
                );
                let actions = self.actions("Fixed remote command (no credentials)")?;
                let auth = match self
                    .choice("SSH authentication (key, password)", &["key", "password"])?
                    .as_str()
                {
                    "key" => self.ssh_key()?,
                    _ => SshAuth::Password { login: login()? },
                };
                Provider::Ssh {
                    host,
                    port,
                    fingerprint,
                    auth,
                    actions,
                }
            }
            "db" => Provider::Db {
                host: self.host()?,
                port: self.port(5432)?,
                database: self.field("PostgreSQL database name", false)?,
                ca: self.import_ca()?,
                actions: self.actions("Fixed PostgreSQL statement (read-only, no credentials)")?,
                login: login()?,
            },
            _ => {
                let origin = self.origin()?;
                let ca = self.import_ca()?;
                let page = self.path("Login page GET path")?;
                let submit = self.path("Form POST path")?;
                let verify = self.path(
                    "Protected verification GET path (returns 2xx only when authenticated)",
                )?;
                ensure!(
                    verify != page && verify != submit,
                    "verification needs a separate protected path"
                );
                let username_field = self.field("Username form field", false)?;
                let password_field = self.field("Password form field", false)?;
                let csrf = self.field("Hidden CSRF field (blank if none)", true)?;
                ensure!(
                    username_field != password_field
                        && csrf != username_field
                        && csrf != password_field,
                    "form field names must be distinct"
                );
                Provider::Browser {
                    origin,
                    ca,
                    page,
                    submit,
                    verify,
                    username_field,
                    password_field,
                    csrf_field: (!csrf.is_empty()).then_some(csrf),
                    session_cookie: self.field("Session cookie name", false)?,
                    login: login()?,
                }
            }
        };
        Ok(Credential { approval, provider })
    }

    pub fn update_policy(&mut self, credential: &mut Credential) -> Result<()> {
        ensure!(
            !matches!(credential.provider, Provider::Hubspot { .. }),
            "owner-only HubSpot policy is fixed"
        );
        credential.approval = self.yes("Require owner approval for every operation? [y/N]")?;
        match &mut credential.provider {
            Provider::Http { routes, .. } => *routes = self.routes()?,
            Provider::Ssh { actions, .. } => {
                *actions = self.actions("Fixed remote command (no credentials)")?
            }
            Provider::Db { actions, .. } => {
                *actions = self.actions("Fixed PostgreSQL statement (read-only, no credentials)")?
            }
            Provider::Browser { .. } | Provider::Hubspot { .. } => {}
        }
        Ok(())
    }

    pub fn rotate(&mut self, provider: &mut Provider) -> Result<()> {
        match provider {
            Provider::Hubspot { token } => *token = http_token("New HubSpot contacts token")?,
            Provider::Http { auth, .. } => match auth {
                HttpAuth::Bearer { token } => *token = http_token("New bearer token")?,
                HttpAuth::ApiKey { token, .. } => *token = http_token("New API key")?,
                HttpAuth::Basic { login, .. } => *login = basic_login()?,
            },
            Provider::Ssh { auth, .. } => match auth {
                SshAuth::Key { .. } => *auth = self.ssh_key()?,
                SshAuth::Password { login: current } => *current = login()?,
            },
            Provider::Db { login: current, .. } | Provider::Browser { login: current, .. } => {
                *current = login()?
            }
        }
        Ok(())
    }

    pub fn shortcut(&mut self, vault: &model::Vault) -> Result<model::Operation> {
        use model::Operation;
        let alias = self.name("Credential alias")?;
        let credential = vault
            .credentials
            .get(&alias)
            .context("unknown credential alias")?;
        let operation = match &credential.provider {
            Provider::Http { routes, .. } => {
                for (index, route) in routes.iter().enumerate() {
                    writeln!(
                        self.0.get_mut(),
                        "{}  {} {}",
                        index + 1,
                        route.method.as_str(),
                        route.path
                    )?;
                }
                let selection: usize = self
                    .ask("Allowed route number")?
                    .parse()
                    .context("invalid route number")?;
                let route = selection
                    .checked_sub(1)
                    .and_then(|index| routes.get(index))
                    .context("invalid route number")?;
                Operation::Http {
                    alias,
                    method: route.method,
                    path: route.path.clone(),
                }
            }
            Provider::Ssh { actions, .. } | Provider::Db { actions, .. } => {
                writeln!(
                    self.0.get_mut(),
                    "Allowed actions: {}",
                    actions.keys().cloned().collect::<Vec<_>>().join(", ")
                )?;
                let action = self.name("Allowed action name")?;
                ensure!(actions.contains_key(&action), "unknown action");
                if credential.provider.kind() == "ssh" {
                    Operation::Ssh { alias, action }
                } else {
                    Operation::Db { alias, action }
                }
            }
            Provider::Browser { .. } => Operation::Browser { alias },
            Provider::Hubspot { .. } => {
                anyhow::bail!("owner-only HubSpot credentials are unavailable for shortcuts")
            }
        };
        Ok(operation)
    }
}

fn login() -> Result<Login> {
    Ok(Login {
        username: password("Username (hidden)")?,
        password: password("Password (hidden)")?,
    })
}

fn basic_login() -> Result<Login> {
    let login = login()?;
    ensure!(
        !login.username.read().contains(':'),
        "Basic authentication usernames cannot contain a colon"
    );
    Ok(login)
}

fn http_token(label: &str) -> Result<Secret> {
    let token = password(label)?;
    ensure!(
        token.read().bytes().all(|byte| byte.is_ascii_graphic()),
        "enter a token without whitespace or control characters"
    );
    Ok(token)
}

fn expand_path(path: &str) -> Result<PathBuf> {
    if let Some(relative) = path.strip_prefix("~/") {
        return Ok(
            PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(relative),
        );
    }
    Ok(PathBuf::from(path))
}

pub fn check_name(name: &str) -> Result<()> {
    ensure!(
        model::name_is_valid(name),
        "use 1 to 64 lowercase letters, digits, hyphens or underscores, beginning with a letter"
    );
    Ok(())
}
