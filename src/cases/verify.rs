use super::{Case, CaseFiles, demo, replay};
use crate::protocol::Reply;
use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const MAX_ADAPTER: u64 = 128 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Reference {
    version: u16,
    verifier_sha256: String,
    case_sha256: CaseDigests,
    baseline: Revision,
    candidate: Revision,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CaseDigests {
    manifest: String,
    fixtures: String,
    expectations: String,
    notes: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Revision {
    revision: String,
    artifact_sha256: String,
}

pub async fn run(
    directory: &Path,
    reference: &Path,
    baseline: &Path,
    candidate: &Path,
    java_home: &Path,
) -> Result<Reply> {
    let reference: Reference = serde_json::from_slice(&read_file(reference, 8192, "reference")?)
        .map_err(|_| anyhow!("invalid trusted verification reference"))?;
    ensure!(
        reference.version == 1,
        "unsupported verification reference version"
    );
    ensure!(
        revision_is_valid(&reference.baseline.revision)
            && revision_is_valid(&reference.candidate.revision)
            && reference.baseline.revision != reference.candidate.revision,
        "reference must pin two distinct Git revisions"
    );
    let verifier = read_file(&std::env::current_exe()?, MAX_ADAPTER, "verifier")?;
    check_digest(&verifier, &reference.verifier_sha256, "verifier")?;
    let files = CaseFiles::read(directory)?;
    check_digest(
        &files.manifest,
        &reference.case_sha256.manifest,
        "case.json",
    )?;
    check_digest(
        &files.fixtures,
        &reference.case_sha256.fixtures,
        "fixtures.json",
    )?;
    check_digest(
        &files.expect,
        &reference.case_sha256.expectations,
        "expect.json",
    )?;
    check_digest(&files.notes, &reference.case_sha256.notes, "README.md")?;
    let case = Case::parse(&files.manifest, &files.fixtures, &files.expect)?;
    let scratch =
        tempfile::tempdir().context("could not prepare private verification scratch space")?;
    let baseline = stage(baseline, &reference.baseline, &scratch, "baseline.jar")?;
    let candidate = stage(candidate, &reference.candidate, &scratch, "candidate.jar")?;

    let mut data = json!({
        "case": case.manifest.case,
        "baselineRevision": reference.baseline.revision,
        "candidateRevision": reference.candidate.revision,
        "baselineArtifactSha256": reference.baseline.artifact_sha256,
        "candidateArtifactSha256": reference.candidate.artifact_sha256,
        "verifierSha256": reference.verifier_sha256,
        "failureSignature": case.expect.failure_signature,
    });
    let baseline_rows = match replay::execute(&case, baseline.path(), java_home).await {
        Ok(rows) => rows,
        Err(_) => return Ok(inconclusive(data, "baseline_replay_unavailable")),
    };
    let baseline_outcome = demo::classify(&case.expect, &baseline_rows);
    data["baselineOutcome"] = json!(baseline_outcome);
    if baseline_outcome != "expected_failure" {
        return Ok(inconclusive(data, "baseline_signature_mismatch"));
    }
    let candidate_rows = match replay::execute(&case, candidate.path(), java_home).await {
        Ok(rows) => rows,
        Err(_) => return Ok(inconclusive(data, "candidate_replay_unavailable")),
    };
    let candidate_outcome = demo::classify(&case.expect, &candidate_rows);
    data["candidateOutcome"] = json!(candidate_outcome);
    if candidate_outcome != "candidate_passed" {
        return Ok(inconclusive(data, "candidate_assertions_failed"));
    }
    Ok(Reply::data("verified_offline", data))
}

fn inconclusive(mut data: serde_json::Value, reason: &str) -> Reply {
    data["reason"] = json!(reason);
    Reply {
        ok: false,
        code: "verification_inconclusive".into(),
        data: Some(data),
    }
}

fn read_file(path: &Path, limit: u64, label: &str) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("could not open {label}"))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= limit,
        "invalid {label} file type or size"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "{label} exceeds the allowed size"
    );
    Ok(bytes)
}

fn stage(
    path: &Path,
    reference: &Revision,
    scratch: &tempfile::TempDir,
    label: &str,
) -> Result<tempfile::NamedTempFile> {
    let bytes = read_file(path, MAX_ADAPTER, label)?;
    check_digest(&bytes, &reference.artifact_sha256, label)?;
    let mut file = tempfile::NamedTempFile::new_in(scratch.path())?;
    file.write_all(&bytes)?;
    file.as_file().sync_data()?;
    Ok(file)
}

fn check_digest(data: &[u8], expected: &str, label: &str) -> Result<()> {
    let digest = crate::vault::hex(&Sha256::digest(data));
    ensure!(digest == expected, "trusted digest mismatch for {label}");
    Ok(())
}

fn revision_is_valid(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
