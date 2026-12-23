use crate::{model::SshAuth, protocol::Reply};
use anyhow::{Result, bail, ensure};
use russh::{
    ChannelMsg, client,
    keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use std::{sync::Arc, time::Duration};

struct HostPin(String);

impl client::Handler for HostPin {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        Ok(key.fingerprint(HashAlg::Sha256).to_string() == self.0)
    }
}

pub async fn command(
    host: &str,
    port: u16,
    fingerprint: &str,
    auth: &SshAuth,
    command: &str,
) -> Result<Reply> {
    let config = client::Config {
        inactivity_timeout: Some(Duration::from_secs(10)),
        ..Default::default()
    };
    let mut session = client::connect(
        Arc::new(config),
        (host, port),
        HostPin(fingerprint.to_owned()),
    )
    .await?;
    let authenticated = match auth {
        SshAuth::Password { login } => {
            session
                .authenticate_password(login.username.read(), login.password.read())
                .await?
        }
        SshAuth::Key {
            username,
            private_key,
            passphrase,
        } => {
            let key = russh::keys::decode_secret_key(
                private_key.read(),
                passphrase.as_ref().map(|value| value.read()),
            )?;
            let hash = session.best_supported_rsa_hash().await?.flatten();
            session
                .authenticate_publickey(
                    username.read(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await?
        }
    };
    ensure!(authenticated.success(), "SSH authentication failed");
    let mut channel = session.channel_open_session().await?;
    channel.exec(true, command).await?;
    channel.eof().await?;
    let mut status = None;
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            ChannelMsg::Failure | ChannelMsg::ExitSignal { .. } => bail!("SSH operation failed"),
            _ => {}
        }
    }
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    ensure!(status == Some(0), "SSH operation unsuccessful");
    Ok(Reply::success("completed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Login, Secret};
    use russh::{
        Channel, ChannelId,
        keys::{Algorithm, PrivateKey, ssh_key::LineEnding},
        server,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    const PASSWORD: &str = "synthetic-ssh-test-password";

    struct Fixture {
        accepted_key: String,
        auths: Arc<AtomicUsize>,
    }

    impl server::Handler for Fixture {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<server::Auth, Self::Error> {
            self.auths.fetch_add(1, Ordering::Relaxed);
            if user == "fixture" && password == PASSWORD {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: server::VerifiedPublicKey<'_>,
        ) -> Result<server::Auth, Self::Error> {
            self.auths.fetch_add(1, Ordering::Relaxed);
            if user == "fixture"
                && key.public_key.fingerprint(HashAlg::Sha256).to_string() == self.accepted_key
            {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            command: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            assert_eq!(command, b"fixture-status");
            session.channel_success(channel)?;
            session.data(channel, PASSWORD.as_bytes())?;
            session.extended_data(channel, 1, PASSWORD.as_bytes())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn verified_ssh_accepts_password_and_key_and_discards_output() {
        let server_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let fingerprint = server_key.fingerprint(HashAlg::Sha256).to_string();
        let accepted_key = client_key.fingerprint(HashAlg::Sha256).to_string();
        let config = Arc::new(server::Config {
            keys: vec![server_key],
            ..Default::default()
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auths = Arc::new(AtomicUsize::new(0));
        let fixture_auths = auths.clone();
        let fixture = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let config = config.clone();
                let handler = Fixture {
                    accepted_key: accepted_key.clone(),
                    auths: fixture_auths.clone(),
                };
                tokio::spawn(async move {
                    if let Ok(session) = server::run_stream(config, stream, handler).await {
                        let _ = session.await;
                    }
                });
            }
        });
        let password = SshAuth::Password {
            login: Login {
                username: Secret::new("fixture".into()),
                password: Secret::new(PASSWORD.into()),
            },
        };
        let key = SshAuth::Key {
            username: Secret::new("fixture".into()),
            private_key: Secret::new(client_key.to_openssh(LineEnding::LF).unwrap().to_string()),
            passphrase: None,
        };
        let mismatched = command(
            "127.0.0.1",
            port,
            "SHA256:wrong",
            &password,
            "fixture-status",
        )
        .await;
        assert!(mismatched.is_err());
        assert_eq!(auths.load(Ordering::Relaxed), 0);
        for auth in [&password, &key] {
            let response = tokio::time::timeout(
                Duration::from_secs(5),
                command("127.0.0.1", port, &fingerprint, auth, "fixture-status"),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(response.ok);
            assert!(!serde_json::to_string(&response).unwrap().contains(PASSWORD));
        }
        assert_eq!(auths.load(Ordering::Relaxed), 2);
        fixture.await.unwrap();
    }
}
