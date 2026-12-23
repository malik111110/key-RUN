use crate::{model::Secret, protocol::Reply};
use anyhow::{Result, ensure};
use reqwest::{StatusCode, Url};
use serde::Deserialize;
use std::time::Duration;
use zeroize::Zeroizing;

const ORIGIN: &str = "https://api.hubapi.com";
const MAX_BODY: usize = 32 * 1024;

#[derive(Deserialize)]
struct ContactReference {
    id: String,
}

pub fn validate_reference(reference: &str) -> Result<()> {
    ensure!(
        (1..=32).contains(&reference.len()) && reference.bytes().all(|byte| byte.is_ascii_digit()),
        "contact reference must be a numeric HubSpot record ID"
    );
    Ok(())
}

pub async fn check(token: &Secret, reference: &str) -> Reply {
    let status = async {
        let client = super::web::client(None)?.build()?;
        check_with_client(&client, token, reference).await
    }
    .await
    .unwrap_or("contacts_check_inconclusive");
    Reply {
        ok: status == "contacts_read_succeeded",
        code: status.into(),
        data: Some(serde_json::json!({"operation": "hubspot_contacts_read"})),
    }
}

async fn check_with_client(
    client: &reqwest::Client,
    token: &Secret,
    reference: &str,
) -> Result<&'static str> {
    validate_reference(reference)?;
    let mut url = Url::parse(ORIGIN)?;
    url.path_segments_mut()
        .expect("fixed HTTPS origin")
        .extend(["crm", "objects", "2026-03", "contacts", reference]);
    url.query_pairs_mut()
        .append_pair("properties", "hs_object_id");
    let mut response = client
        .get(url)
        .timeout(Duration::from_secs(10))
        .header(
            reqwest::header::AUTHORIZATION,
            super::web::bearer_value(token)?,
        )
        .send()
        .await?;
    match response.status() {
        StatusCode::UNAUTHORIZED => return Ok("contacts_authentication_failed"),
        StatusCode::FORBIDDEN => return Ok("contacts_permission_denied"),
        StatusCode::NOT_FOUND => return Ok("contact_reference_unavailable"),
        StatusCode::TOO_MANY_REQUESTS => return Ok("contacts_rate_limited"),
        StatusCode::OK => {}
        _ => return Ok("contacts_check_inconclusive"),
    }
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_BODY {
            return Ok("contacts_check_inconclusive");
        }
        body.extend_from_slice(&chunk);
    }
    let contact: ContactReference = serde_json::from_slice(&body)?;
    Ok(if contact.id == reference {
        "contacts_read_succeeded"
    } else {
        "contacts_check_inconclusive"
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    #[allow(deprecated, reason = "Match the application's ring TLS provider")]
    async fn pinned_contact_check_uses_one_bounded_https_read() {
        let fixture = rcgen::generate_simple_self_signed(vec!["api.hubapi.com".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(fixture.signing_key.serialize_der());
        let tls = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![fixture.cert.der().clone()], key.into())
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = super::super::web::client(Some(&fixture.cert.pem()))
            .unwrap()
            .resolve("api.hubapi.com", listener.local_addr().unwrap())
            .build()
            .unwrap();
        let server = tokio::spawn(async move {
            for (status, headers, body) in [
                (
                    "200 OK",
                    "",
                    r#"{"id":"12345","message":"synthetic-private-text"}"#.into(),
                ),
                ("401 Unauthorized", "", "synthetic-private-error".into()),
                ("404 Not Found", "", String::new()),
                ("429 Too Many Requests", "", String::new()),
                (
                    "302 Found",
                    "Location: https://api.hubapi.com/other\r\n",
                    String::new(),
                ),
                ("200 OK", "", "x".repeat(MAX_BODY + 1)),
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut peer = acceptor.accept(stream).await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(peer.read_u8().await.unwrap());
                    assert!(request.len() < 4096);
                }
                let text = std::str::from_utf8(&request).unwrap();
                assert!(text.starts_with(
                    "GET /crm/objects/2026-03/contacts/12345?properties=hs_object_id HTTP/1.1\r\n"
                ));
                assert!(
                    text.lines()
                        .any(|line| line == "authorization: Bearer synthetic-fixture-token")
                );
                let response = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                peer.write_all(response.as_bytes()).await.unwrap();
                let _ = peer.shutdown().await;
            }
        });
        let token = Secret::new("synthetic-fixture-token".into());
        for expected in [
            "contacts_read_succeeded",
            "contacts_authentication_failed",
            "contact_reference_unavailable",
            "contacts_rate_limited",
            "contacts_check_inconclusive",
            "contacts_check_inconclusive",
        ] {
            assert_eq!(
                check_with_client(&client, &token, "12345").await.unwrap(),
                expected
            );
        }
        assert!(validate_reference("12345/other").is_err());
        server.await.unwrap();
    }
}
