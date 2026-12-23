mod database;
pub mod hubspot;
mod ssh;
mod web;

use crate::model::{Operation, Provider};
use crate::protocol::Reply;
use anyhow::{Result, anyhow, ensure};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::time::Duration;

pub const EXECUTION_TIME: Duration = Duration::from_secs(20);

pub async fn execute(operation: &Operation, provider: &Provider) -> Reply {
    let result = tokio::time::timeout(EXECUTION_TIME, async {
        match (operation, provider) {
            (
                Operation::Http { method, path, .. },
                Provider::Http {
                    origin, ca, auth, ..
                },
            ) => web::request(origin, ca.as_deref(), auth, *method, path).await,
            (
                Operation::Ssh { action, .. },
                Provider::Ssh {
                    host,
                    port,
                    fingerprint,
                    auth,
                    actions,
                },
            ) => ssh::command(host, *port, fingerprint, auth, &actions[action]).await,
            (
                Operation::Db { action, .. },
                Provider::Db {
                    host,
                    port,
                    database,
                    ca,
                    login,
                    actions,
                },
            ) => {
                database::query(
                    host,
                    *port,
                    database,
                    ca.as_deref(),
                    login,
                    &actions[action],
                )
                .await
            }
            (
                Operation::Browser { .. },
                Provider::Browser {
                    origin,
                    ca,
                    login,
                    page,
                    submit,
                    verify,
                    username_field,
                    password_field,
                    csrf_field,
                    session_cookie,
                },
            ) => {
                web::form_login(web::Form {
                    origin,
                    ca: ca.as_deref(),
                    login,
                    page,
                    submit,
                    verify,
                    username_field,
                    password_field,
                    csrf_field: csrf_field.as_deref(),
                    session_cookie,
                })
                .await
            }
            _ => Err(anyhow!("unavailable")),
        }
    })
    .await;

    // Upstream errors may contain secrets or arbitrary server-controlled text.
    match result {
        Ok(Ok(reply)) => reply,
        Ok(Err(_)) => Reply::error("operation_failed"),
        Err(_) => Reply::error("operation_timed_out"),
    }
}

pub fn roots(ca: Option<&str>) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(pem) = ca {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert?)?;
        }
        ensure!(!roots.is_empty(), "CA file contains no valid certificates");
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(roots)
}

pub fn validate_ssh_key(private_key: &str, passphrase: Option<&str>) -> bool {
    russh::keys::decode_secret_key(private_key, passphrase).is_ok()
}

#[allow(
    deprecated,
    reason = "Use the ring provider for standalone builds on all supported targets"
)]
fn tls_config(ca: Option<&str>) -> Result<rustls::ClientConfig> {
    Ok(
        rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots(ca)?)
        .with_no_client_auth(),
    )
}
