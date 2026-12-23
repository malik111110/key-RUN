use crate::{
    cases::{CapturedPhone, MAX_CAPTURE_CONTACTS},
    model::Secret,
    protocol::Reply,
};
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
    let response = contact(client, token, reference, "hs_object_id").await?;
    match response.status() {
        StatusCode::UNAUTHORIZED => return Ok("contacts_authentication_failed"),
        StatusCode::FORBIDDEN => return Ok("contacts_permission_denied"),
        StatusCode::NOT_FOUND => return Ok("contact_reference_unavailable"),
        StatusCode::TOO_MANY_REQUESTS => return Ok("contacts_rate_limited"),
        StatusCode::OK => {}
        _ => return Ok("contacts_check_inconclusive"),
    }
    let Ok(body) = bounded_body(response).await else {
        return Ok("contacts_check_inconclusive");
    };
    let contact: ContactReference = serde_json::from_slice(&body)?;
    Ok(if contact.id == reference {
        "contacts_read_succeeded"
    } else {
        "contacts_check_inconclusive"
    })
}

async fn contact(
    client: &reqwest::Client,
    token: &Secret,
    reference: &str,
    property: &str,
) -> Result<reqwest::Response> {
    validate_reference(reference)?;
    let mut url = Url::parse(ORIGIN)?;
    url.path_segments_mut()
        .expect("fixed HTTPS origin")
        .extend(["crm", "objects", "2026-03", "contacts", reference]);
    url.query_pairs_mut().append_pair("properties", property);
    Ok(client
        .get(url)
        .timeout(Duration::from_secs(10))
        .header(
            reqwest::header::AUTHORIZATION,
            super::web::bearer_value(token)?,
        )
        .send()
        .await?)
}

async fn bounded_body(mut response: reqwest::Response) -> Result<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_BODY {
            anyhow::bail!("response exceeds size limit");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub async fn capture_phones(token: &Secret, references: &[&str]) -> Result<Vec<CapturedPhone>> {
    let client = super::web::client(None)
        .and_then(|builder| Ok(builder.build()?))
        .map_err(|_| anyhow::anyhow!("could not initialize the HubSpot connector"))?;
    tokio::time::timeout(
        Duration::from_secs(60),
        capture_with_client(&client, token, references),
    )
    .await
    .map_err(|_| anyhow::anyhow!("HubSpot capture exceeded its time limit"))?
}

async fn capture_with_client(
    client: &reqwest::Client,
    token: &Secret,
    references: &[&str],
) -> Result<Vec<CapturedPhone>> {
    ensure!(
        (1..=MAX_CAPTURE_CONTACTS).contains(&references.len())
            && references
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == references.len(),
        "select one to four distinct contacts"
    );
    for reference in references {
        validate_reference(reference)?;
    }
    let mut phones = Vec::with_capacity(references.len());
    for reference in references {
        let response = contact(client, token, reference, "phone")
            .await
            .map_err(|_| anyhow::anyhow!("HubSpot contact read unavailable"))?;
        ensure!(
            response.status() == StatusCode::OK,
            "HubSpot contact read failed"
        );
        let body = bounded_body(response).await.map_err(|_| {
            anyhow::anyhow!("HubSpot contact response exceeded bounds or could not be read")
        })?;
        let captured: CapturedContact = serde_json::from_slice(&body).map_err(|_| {
            anyhow::anyhow!("HubSpot contact response did not match the capture schema")
        })?;
        ensure!(
            Zeroizing::new(captured.id).as_str() == *reference,
            "HubSpot contact response did not match the requested record"
        );
        phones.push(captured.properties.phone);
    }
    Ok(phones)
}

#[derive(Deserialize)]
struct CapturedContact {
    id: String,
    properties: CapturedProperties,
}

#[derive(Deserialize)]
struct CapturedProperties {
    #[serde(default = "missing", deserialize_with = "phone_state")]
    phone: CapturedPhone,
}

fn missing() -> CapturedPhone {
    CapturedPhone::Missing
}

fn phone_state<'de, D: serde::Deserializer<'de>>(value: D) -> Result<CapturedPhone, D::Error> {
    use serde::de::Error;
    let phone = Option::<String>::deserialize(value)?.map(Secret::new);
    match phone {
        None => Ok(CapturedPhone::Null),
        Some(value) if value.read().is_empty() => Ok(CapturedPhone::Empty),
        Some(value) if value.read().len() <= 256 => Ok(CapturedPhone::Value(value)),
        Some(_) => Err(D::Error::custom("phone exceeds size limit")),
    }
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
            let checks = [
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
            ]
            .into_iter()
            .map(|(status, headers, body)| ("12345", "hs_object_id", status, headers, body));
            let captures = [
                ("12345", "phone", "200 OK", "", r#"{"id":"12345","properties":{"phone":"synthetic-contact-phone","notes":"ignored-provider-free-text","firstname":"synthetic-original-name","email":"synthetic-original-email@example.test","unknown":"synthetic-original-unmapped"}}"#.into()),
                ("12346", "phone", "200 OK", "", r#"{"id":"12346","properties":{"phone":null}}"#.into()),
                ("12347", "phone", "200 OK", "", r#"{"id":"12347","properties":{"phone":167}}"#.into()),
            ];
            for (reference, property, status, headers, body) in checks.chain(captures) {
                let (stream, _) = listener.accept().await.unwrap();
                let mut peer = acceptor.accept(stream).await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(peer.read_u8().await.unwrap());
                    assert!(request.len() < 4096);
                }
                let text = std::str::from_utf8(&request).unwrap();
                assert!(text.starts_with(&format!(
                    "GET /crm/objects/2026-03/contacts/{reference}?properties={property} HTTP/1.1\r\n"
                )));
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
        assert!(
            capture_with_client(&client, &token, &["12345"; 5])
                .await
                .is_err()
        );
        assert!(
            capture_with_client(&client, &token, &["12345", "12345"])
                .await
                .is_err()
        );
        let phones = capture_with_client(&client, &token, &["12345", "12346"])
            .await
            .unwrap();
        assert!(
            matches!(&phones[0], CapturedPhone::Value(value) if value.read() == "synthetic-contact-phone")
        );
        assert!(matches!(&phones[1], CapturedPhone::Null));
        let draft = crate::cases::transform_capture(
            "crm-test".into(),
            &phones,
            crate::cases::FailureReport::Count { sync: 1, count: 1 },
        )
        .unwrap();
        for (_, bytes) in draft.documents() {
            let output = std::str::from_utf8(bytes).unwrap();
            for canary in [
                "12345",
                "12346",
                "synthetic-contact-phone",
                "synthetic-fixture-token",
                "ignored-provider-free-text",
                "synthetic-original-",
            ] {
                assert!(!output.contains(canary));
            }
        }

        assert!(
            capture_with_client(&client, &token, &["12347"])
                .await
                .is_err()
        );
        server.await.unwrap();
    }
}
