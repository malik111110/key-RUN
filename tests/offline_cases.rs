use serde_json::{Value, json};
use std::process::{Command, Output};
const EXPECT: &str = include_str!("../examples/crm-sync/expect.json");

fn offline_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keyrun"));
    command
        .env_clear()
        .env("KEYRUN_SOCKET", "/unavailable/keyrun.sock")
        .args(["--vault-dir", "invalid-relative-vault", "--json"]);
    command
}

fn reply(output: &Output) -> Value {
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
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
