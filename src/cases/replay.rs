use super::Case;
use crate::protocol::Reply;
use anyhow::{Result, bail};
use std::path::Path;

pub(super) use isolated::execute;

pub async fn run(directory: &Path, adapter: &Path, java_home: &Path) -> Result<Reply> {
    let case = Case::load(directory)?;
    let report = isolated::execute(&case, adapter, java_home).await?;
    let outcome = super::demo::classify(&case.expect, &report);
    Ok(Reply {
        ok: outcome == "candidate_passed",
        code: outcome.into(),
        data: Some(serde_json::json!({
            "case": case.manifest.case,
            "execution": "isolated_replay",
            "identitiesAfterEachSync": report,
        })),
    })
}

#[cfg(not(target_os = "linux"))]
mod isolated {
    use super::*;
    use crate::cases::Identity;

    pub(in crate::cases) async fn execute(
        _: &Case,
        _: &Path,
        _: &Path,
    ) -> Result<Vec<Vec<Identity>>> {
        bail!("isolated replay requires Linux with Bubblewrap")
    }
}

#[cfg(target_os = "linux")]
mod isolated {
    use super::*;
    use crate::cases::{Identity, MAX_CONTACTS, MAX_SYNCS};
    use anyhow::{Context, ensure};
    use serde::Deserialize;
    use std::{fs, process::Stdio, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::process::Command;

    const MAX_OUTPUT: u64 = 32 * 1024;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Output {
        identities_after_each_sync: Vec<Vec<Identity>>,
    }

    pub(in crate::cases) async fn execute(
        case: &Case,
        adapter: &Path,
        java_home: &Path,
    ) -> Result<Vec<Vec<Identity>>> {
        let adapter =
            fs::canonicalize(adapter).context("prepare a trusted adapter JAR before replay")?;
        let java_home =
            fs::canonicalize(java_home).context("provide a trusted Java runtime directory")?;
        ensure!(
            adapter.is_file() && java_home.join("bin/java").is_file(),
            "replay requires an adapter JAR and a Java runtime"
        );
        let payload = serde_json::to_vec(&serde_json::json!({
            "pages": case.fixtures.pages,
            "repeat": case.expect.repeat,
        }))?;
        let mut command = Command::new("/usr/bin/bwrap");
        command.env_clear().args([
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--cap-drop",
            "ALL",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/home",
            "--setenv",
            "HOME",
            "/home",
        ]);
        if fs::symlink_metadata("/usr/local").is_ok_and(|entry| entry.is_dir()) {
            command.args(["--tmpfs", "/usr/local"]);
        }
        command
            .args(["--chdir", "/tmp", "--ro-bind"])
            .arg(java_home)
            .args(["/runtime", "--ro-bind"])
            .arg(adapter)
            .args([
                "/adapter.jar",
                "--",
                "/runtime/bin/java",
                "-XX:-UsePerfData",
                "-Duser.home=/home",
                "-Djava.io.tmpdir=/tmp",
                "-jar",
                "/adapter.jar",
            ]);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("could not start Linux Bubblewrap; install it and enable user namespaces")?;
        let mut input = child.stdin.take().context("adapter input unavailable")?;
        let mut output = child
            .stdout
            .take()
            .context("adapter output unavailable")?
            .take(MAX_OUTPUT + 1);
        let mut bytes = Vec::new();
        let result = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::try_join!(
                async move { input.write_all(&payload).await },
                output.read_to_end(&mut bytes),
                child.wait()
            )
        })
        .await
        .context("isolated replay timed out")?;
        let (_, _, status) =
            result.context("isolated replay ended before a report was available")?;
        if !status.success() {
            bail!(
                "isolated adapter did not complete; check Bubblewrap, Java, and fixture coverage"
            );
        }
        ensure!(
            bytes.len() as u64 <= MAX_OUTPUT,
            "adapter report exceeds the size limit"
        );
        let mut report: Output = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid adapter report schema"))?;
        let rows = &mut report.identities_after_each_sync;
        ensure!(
            rows.len() == case.expect.repeat
                && rows
                    .iter()
                    .all(|sync| sync.len() <= MAX_CONTACTS * MAX_SYNCS
                        && sync.iter().all(|identity| identity.valid())),
            "adapter report does not match the replay limits"
        );
        for sync in rows.iter_mut() {
            sync.sort_unstable();
        }
        Ok(report.identities_after_each_sync)
    }
}
