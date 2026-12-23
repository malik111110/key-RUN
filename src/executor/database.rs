use crate::{model::Login, protocol::Reply};
use anyhow::{Result, anyhow, ensure};
use futures_util::{TryStreamExt, pin_mut};
use serde_json::json;
use std::time::Duration;
use tokio_postgres::config::SslMode;

const MAX_ROWS: u32 = 10_000;

pub async fn query(
    host: &str,
    port: u16,
    database: &str,
    ca: Option<&str>,
    login: &Login,
    statement: &str,
) -> Result<Reply> {
    let tls = super::tls_config(ca)?;
    let mut config = tokio_postgres::Config::new();
    config
        .host(host)
        .port(port)
        .dbname(database)
        .user(login.username.read())
        .password(login.password.read())
        .ssl_mode(SslMode::Require)
        .connect_timeout(Duration::from_secs(5));
    let (mut client, connection) = config
        .connect(tokio_postgres_rustls::MakeRustlsConnect::new(tls))
        .await?;
    drop(config);
    let execute = async {
        let transaction = client.build_transaction().read_only(true).start().await?;
        transaction
            .batch_execute("SET LOCAL statement_timeout = '10s'; SET LOCAL lock_timeout = '3s'")
            .await?;
        let count = {
            let rows = transaction
                .query_raw(statement, std::iter::empty::<&str>())
                .await?;
            pin_mut!(rows);
            let mut count = 0;
            while rows.try_next().await?.is_some() {
                count += 1;
                ensure!(count <= MAX_ROWS, "row limit exceeded");
            }
            count
        };
        transaction.rollback().await?;
        Ok(Reply::data("completed", json!({ "row_count": count })))
    };
    tokio::select! {
        result = execute => result,
        _ = connection => Err(anyhow!("database transport closed")),
    }
}
