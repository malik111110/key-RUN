use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const CASE: &str = include_str!("../examples/crm-sync/case.json");
const FIXTURES: &str = include_str!("../examples/crm-sync/fixtures.json");
const EXPECT: &str = include_str!("../examples/crm-sync/expect.json");
const README: &str = include_str!("../examples/crm-sync/README.md");

fn offline_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keyrun"));
    command
        .env_clear()
        .env("KEYRUN_SOCKET", "/unavailable/keyrun.sock")
        .args(["--vault-dir", "invalid-relative-vault", "--json"]);
    command
}

fn sample() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("case");
    fs::create_dir(&path).unwrap();
    for (name, content) in [
        ("case.json", CASE),
        ("fixtures.json", FIXTURES),
        ("expect.json", EXPECT),
        ("README.md", README),
    ] {
        fs::write(path.join(name), content).unwrap();
    }
    (directory, path)
}

fn inspect(path: &Path) -> Output {
    offline_command().arg("inspect").arg(path).output().unwrap()
}

fn reply(output: &Output) -> Value {
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn golden_case_validates_with_no_vault_and_keeps_provenance() {
    let (_temp, path) = sample();
    let output = inspect(&path);
    let response = reply(&output);
    assert!(output.status.success(), "{response}");
    assert_eq!(response["code"], "case_validated");
    assert_eq!(response["data"]["relationships"]["distinctIdentities"], 4);
    assert_eq!(response["data"]["pages"], 2);
    assert_eq!(
        response["data"]["provenance"]["pageBoundaries"],
        "generated"
    );
    assert_eq!(response["data"]["repeat"], 2);
    assert_eq!(
        response["data"]["failureSignature"]["identity"]["contact"],
        101
    );
    assert_eq!(fs::read_to_string(path.join("case.json")).unwrap(), CASE);
}

#[test]
fn demo_runs_twice_and_reports_exact_identities() {
    let output = offline_command()
        .args(["demo", "crm-sync"])
        .output()
        .unwrap();
    let response = reply(&output);
    assert!(output.status.success(), "{response}");
    assert_eq!(response["code"], "crm_demo");
    let scenarios = response["data"]["scenarios"].as_array().unwrap();
    for (scenario, (outcome, counts)) in scenarios.iter().zip([
        ("inconclusive", [4, 4]),
        ("expected_failure", [3, 3]),
        ("different_failure", [4, 8]),
        ("candidate_passed", [4, 4]),
    ]) {
        assert_eq!(scenario["outcome"], outcome);
        let syncs = scenario["identities_after_each_sync"].as_array().unwrap();
        assert_eq!(
            syncs
                .iter()
                .map(|sync| sync.as_array().unwrap().len())
                .collect::<Vec<_>>(),
            counts
        );
    }
    assert_eq!(scenarios.len(), 4);
    assert_eq!(
        scenarios[1]["identities_after_each_sync"][0],
        json!([
            {"account": 1, "contact": 102}, {"account": 1, "contact": 103}, {"account": 1, "contact": 104}
        ])
    );
    assert_eq!(
        scenarios[3]["identities_after_each_sync"],
        serde_json::from_str::<Value>(EXPECT).unwrap()["identitiesAfterEachSync"]
    );
}

#[test]
fn incompatible_metadata_and_fixtures_fail_closed() {
    let (_temp, path) = sample();
    let mut manifest: Value = serde_json::from_str(CASE).unwrap();
    manifest["version"] = json!(2);
    fs::write(path.join("case.json"), manifest.to_string()).unwrap();
    assert_eq!(
        reply(&inspect(&path))["data"]["message"],
        "unsupported case format version"
    );
    manifest["version"] = json!(1);
    manifest["provenance"]["pageBoundaries"] = json!("observed");
    fs::write(path.join("case.json"), manifest.to_string()).unwrap();
    assert!(!inspect(&path).status.success());
    fs::write(path.join("case.json"), CASE).unwrap();
    let mut fixtures: Value = serde_json::from_str(FIXTURES).unwrap();
    fixtures["pages"][1]["contacts"][0]["phone"]["suffix"] = json!(4);
    fs::write(path.join("fixtures.json"), fixtures.to_string()).unwrap();
    assert_eq!(
        reply(&inspect(&path))["data"]["message"],
        "phone equality groups do not match the fixtures"
    );
    fs::write(path.join("fixtures.json"), FIXTURES).unwrap();
    let mut expect: Value = serde_json::from_str(EXPECT).unwrap();
    expect["identitiesAfterEachSync"][1][0] = expect["identitiesAfterEachSync"][1][1].clone();
    fs::write(path.join("expect.json"), expect.to_string()).unwrap();
    assert!(!inspect(&path).status.success());
}

#[test]
fn case_files_are_bounded_data_and_never_echo_rejected_fields() {
    let (_temp, path) = sample();
    fs::write(
        path.join("fixtures.json"),
        include_bytes!("fixtures/cases/rejected-command.json"),
    )
    .unwrap();
    let output = inspect(&path);
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-command-canary"));
    assert_eq!(
        reply(&output)["data"]["message"],
        "fixtures.json does not match the CRM case schema"
    );
    fs::write(path.join("fixtures.json"), vec![b' '; 32 * 1024 + 1]).unwrap();
    assert!(!inspect(&path).status.success());
}

#[test]
fn rejects_symlink_components_symlink_files_and_parent_traversal() {
    let (_temp, path) = sample();
    let link = path.with_file_name("case-link");
    symlink(&path, &link).unwrap();
    assert!(!inspect(&link).status.success());
    assert!(!inspect(&path.join("../case")).status.success());
    fs::rename(path.join("fixtures.json"), path.join("source.json")).unwrap();
    symlink("source.json", path.join("fixtures.json")).unwrap();
    assert!(!inspect(&path).status.success());
}

#[test]
fn recognizes_missing_null_and_empty_phones_without_grouping_them() {
    let (_temp, path) = sample();
    for state in ["missing", "null", "empty"] {
        let mut fixtures: Value = serde_json::from_str(FIXTURES).unwrap();
        fixtures["pages"][0]["contacts"][1]["phone"] = json!({"state": state});
        fixtures["pages"][1]["contacts"][1]["phone"] = json!({"state": state});
        fs::write(path.join("fixtures.json"), fixtures.to_string()).unwrap();
        let output = inspect(&path);
        assert!(output.status.success(), "{}", reply(&output));
    }
}
