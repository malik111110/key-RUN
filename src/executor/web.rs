use crate::model::{HttpAuth, Login, Method, Secret, path_is_valid};
use crate::protocol::Reply;
use anyhow::{Context, Result, ensure};
use reqwest::cookie::{CookieStore, Jar};
use reqwest::header::{AUTHORIZATION, HeaderName, HeaderValue};
use reqwest::{Client, ClientBuilder, StatusCode};
use std::{sync::Arc, time::Duration};
use url::Url;
use zeroize::Zeroizing;

pub(super) fn client(ca: Option<&str>) -> Result<ClientBuilder> {
    Ok(Client::builder()
        .use_preconfigured_tls(super::tls_config(ca)?)
        .https_only(true)
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5)))
}

fn url(origin: &str, path: &str) -> Result<Url> {
    ensure!(path_is_valid(path), "invalid path");
    Ok(Url::parse(&format!("{origin}{path}"))?)
}

pub(super) fn bearer_value(token: &Secret) -> Result<HeaderValue> {
    let value = Zeroizing::new(format!("Bearer {}", token.read()));
    let mut value = HeaderValue::from_str(&value)?;
    value.set_sensitive(true);
    Ok(value)
}

pub async fn request(
    origin: &str,
    ca: Option<&str>,
    auth: &HttpAuth,
    method: Method,
    path: &str,
) -> Result<Reply> {
    let client = client(ca)?.build()?;
    let request = client.request(method.as_str().parse()?, url(origin, path)?);
    let request = match auth {
        HttpAuth::Bearer { token } => request.header(AUTHORIZATION, bearer_value(token)?),
        HttpAuth::ApiKey { header, token } => {
            ensure!(
                matches!(header.as_str(), "x-api-key" | "api-key" | "private-token"),
                "invalid API-key header"
            );
            let mut value = HeaderValue::from_str(token.read())?;
            value.set_sensitive(true);
            request.header(HeaderName::from_bytes(header.as_bytes())?, value)
        }
        HttpAuth::Basic { login } => {
            request.basic_auth(login.username.read(), Some(login.password.read()))
        }
    };
    let response = request.send().await?;
    ensure!(
        response.status().is_success(),
        "remote operation unsuccessful"
    );
    Ok(Reply::success("completed"))
}

pub struct Form<'a> {
    pub origin: &'a str,
    pub ca: Option<&'a str>,
    pub login: &'a Login,
    pub page: &'a str,
    pub submit: &'a str,
    pub verify: &'a str,
    pub username_field: &'a str,
    pub password_field: &'a str,
    pub csrf_field: Option<&'a str>,
    pub session_cookie: &'a str,
}

pub async fn form_login(form: Form<'_>) -> Result<Reply> {
    let jar = Arc::new(Jar::default());
    let client = client(form.ca)?.cookie_provider(jar.clone()).build()?;
    let verify = url(form.origin, form.verify)?;
    let unauthenticated = client.get(verify.clone()).send().await?;
    ensure!(
        matches!(
            unauthenticated.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) || unauthenticated.status().is_redirection(),
        "verification endpoint is not protected"
    );
    drop(unauthenticated);
    let mut initial = client.get(url(form.origin, form.page)?).send().await?;
    ensure!(initial.status().is_success(), "login page unavailable");
    let mut values = vec![
        (form.username_field, form.login.username.read()),
        (form.password_field, form.login.password.read()),
    ];
    let csrf = if let Some(field) = form.csrf_field {
        let mut html = Vec::new();
        while let Some(chunk) = initial.chunk().await? {
            ensure!(
                html.len() + chunk.len() <= 128 * 1024,
                "login form exceeds its size limit"
            );
            html.extend_from_slice(&chunk);
        }
        let csrf = hidden_value(std::str::from_utf8(&html)?, field)?;
        Some((field, csrf))
    } else {
        None
    };
    if let Some((field, value)) = &csrf {
        values.push((field, value.as_str()));
    }
    drop(initial);

    let response = client
        .post(url(form.origin, form.submit)?)
        .form(&values)
        .send()
        .await?;
    ensure!(
        response.status().is_success()
            || matches!(response.status(), StatusCode::FOUND | StatusCode::SEE_OTHER),
        "form rejected"
    );
    ensure!(
        response
            .cookies()
            .any(|cookie| cookie.name() == form.session_cookie && !cookie.value().is_empty()),
        "session cookie missing"
    );
    drop(response);

    let cookies = jar
        .cookies(&verify)
        .context("session cookie is unavailable at verification path")?;
    ensure!(
        cookies.to_str()?.split(';').any(|pair| pair
            .trim()
            .split_once('=')
            .is_some_and(|(name, value)| name == form.session_cookie && !value.is_empty())),
        "session cookie is unavailable at verification path"
    );
    let confirmation = client.get(verify).send().await?;
    ensure!(
        confirmation.status().is_success(),
        "session verification failed"
    );
    Ok(Reply::success("authenticated"))
}

fn hidden_value(html: &str, field: &str) -> Result<Zeroizing<String>> {
    let document = scraper::Html::parse_document(html);
    let selector =
        scraper::Selector::parse("input[type=hidden][name][value]").expect("fixed selector");
    let mut matching = document
        .select(&selector)
        .filter(|input| input.attr("name") == Some(field));
    let value = matching
        .next()
        .and_then(|input| input.attr("value"))
        .context("CSRF field missing")?;
    ensure!(
        matching.next().is_none() && !value.is_empty() && value.len() <= 4096,
        "invalid CSRF field"
    );
    Ok(Zeroizing::new(value.to_owned()))
}
