use super::{Case, Contact, Expectations, Failure, Identity, Phone, equality_groups};
use crate::{cli, protocol::Reply};
use anyhow::Result;
use serde::Serialize;
use std::{collections::BTreeMap, io::Write};

const MANIFEST: &[u8] = include_bytes!("../../examples/crm-sync/case.json");
const FIXTURES: &[u8] = include_bytes!("../../examples/crm-sync/fixtures.json");
const EXPECT: &[u8] = include_bytes!("../../examples/crm-sync/expect.json");

#[derive(Clone, Copy)]
enum Importer {
    ByPhone,
    Insert,
    ByIdentity,
}

#[derive(Serialize)]
struct Scenario {
    name: &'static str,
    outcome: &'static str,
    identities_after_each_sync: Vec<Vec<Identity>>,
}

pub fn run_demo(json: bool) -> Result<()> {
    let case = Case::parse(MANIFEST, FIXTURES, EXPECT)?;
    let original: Vec<_> = case.contacts().cloned().collect();
    let mut unique = original.clone();
    for (suffix, contact) in unique.iter_mut().enumerate() {
        contact.phone = Phone::Value {
            suffix: suffix as u8,
        };
    }
    let scenarios = [
        evaluate(
            "Unique phones / phone key",
            Importer::ByPhone,
            &unique,
            &case,
        ),
        evaluate(
            "Shared phone / phone key",
            Importer::ByPhone,
            &original,
            &case,
        ),
        evaluate(
            "Shared phone / always insert",
            Importer::Insert,
            &original,
            &case,
        ),
        evaluate(
            "Shared phone / account + contact key",
            Importer::ByIdentity,
            &original,
            &case,
        ),
    ];
    if json {
        return cli::print(
            &Reply::data(
                "crm_demo",
                serde_json::json!({
                    "case": case.manifest.case,
                    "provenance": case.manifest.provenance,
                    "pageCount": case.fixtures.pages.len(),
                    "scenarios": scenarios,
                }),
            ),
            true,
        );
    }
    let mut out = std::io::stdout().lock();
    writeln!(out, "CRM sync demo · generated contacts, pages and failure")?;
    writeln!(
        out,
        "Expected one row per account and contact after each sync. Contacts 101 and 103 share a phone."
    )?;
    writeln!(
        out,
        "\n{:<39} {:>6} {:>6}  Result",
        "Scenario", "Sync 1", "Sync 2"
    )?;
    for scenario in scenarios {
        writeln!(
            out,
            "{:<39} {:>6} {:>6}  {}",
            scenario.name,
            scenario.identities_after_each_sync[0].len(),
            scenario.identities_after_each_sync[1].len(),
            scenario.outcome.replace('_', " ")
        )?;
    }
    Ok(())
}

fn evaluate(name: &'static str, importer: Importer, contacts: &[Contact], case: &Case) -> Scenario {
    let mut by_phone = BTreeMap::new();
    let mut by_identity = BTreeMap::new();
    let mut inserted = Vec::new();
    let actual = (0..case.expect.repeat)
        .map(|_| {
            for contact in contacts {
                match importer {
                    Importer::ByPhone => {
                        by_phone.insert(&contact.phone, contact.identity);
                    }
                    Importer::Insert => inserted.push(contact.identity),
                    Importer::ByIdentity => {
                        by_identity.insert(contact.identity, contact.identity);
                    }
                }
            }
            let mut rows = match importer {
                Importer::ByPhone => by_phone.values().copied().collect(),
                Importer::Insert => inserted.clone(),
                Importer::ByIdentity => by_identity.values().copied().collect(),
            };
            rows.sort_unstable();
            rows
        })
        .collect::<Vec<_>>();
    let outcome = if equality_groups(contacts.iter()) != equality_groups(case.contacts()) {
        "inconclusive"
    } else {
        classify(&case.expect, &actual)
    };
    Scenario {
        name,
        outcome,
        identities_after_each_sync: actual,
    }
}

pub(super) fn classify(expect: &Expectations, actual: &[Vec<Identity>]) -> &'static str {
    let expected = expect
        .identities_after_each_sync
        .iter()
        .map(|ids| {
            let mut ids = ids.clone();
            ids.sort_unstable();
            ids
        })
        .collect::<Vec<_>>();
    if actual == expected {
        return "candidate_passed";
    }
    let Some(first) = actual
        .iter()
        .zip(&expected)
        .position(|(actual, expected)| actual != expected)
    else {
        return "different_failure";
    };
    let got = &actual[first];
    let wanted = &expected[first];
    let missing = wanted
        .iter()
        .filter(|id| got.binary_search(id).is_err())
        .copied()
        .collect::<Vec<_>>();
    if got.len() + missing.len() != wanted.len() || got.windows(2).any(|pair| pair[0] == pair[1]) {
        return "different_failure";
    }
    let matches = match expect.failure_signature {
        Failure::ConfirmedMissingIdentity { sync, identity } => {
            first + 1 == sync && missing == [identity]
        }
        Failure::ReportedMissingCount { sync, count } => {
            first + 1 == sync && missing.len() == count
        }
    };
    if matches {
        "expected_failure"
    } else {
        "different_failure"
    }
}
