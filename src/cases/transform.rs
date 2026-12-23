use super::{
    Case, CaseFiles, Contact, Expectations, Failure, Field, Fixtures, Identity, Manifest, Origins,
    Page, Phone, Provenance, Relationships, Source, equality_groups,
};
use crate::model::Secret;
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;

pub(crate) const MAX_CAPTURE_CONTACTS: usize = 4;

pub(crate) enum CapturedPhone {
    Missing,
    Null,
    Empty,
    Value(Secret),
}

pub(crate) enum FailureReport {
    Confirmed { sync: usize, position: usize },
    Count { sync: usize, count: usize },
}

pub(super) fn build(
    name: String,
    phones: &[CapturedPhone],
    failure: FailureReport,
) -> Result<CaseFiles> {
    ensure!(
        (1..=MAX_CAPTURE_CONTACTS).contains(&phones.len()),
        "capture must contain one to four distinct contacts"
    );
    let mut known = BTreeMap::<&str, u8>::new();
    let contacts = phones
        .iter()
        .enumerate()
        .map(|(index, raw)| {
            let phone = match raw {
                CapturedPhone::Missing => Phone::Missing {},
                CapturedPhone::Null => Phone::Null {},
                CapturedPhone::Empty => Phone::Empty {},
                CapturedPhone::Value(raw) => {
                    ensure!(
                        !raw.read().is_empty(),
                        "empty phone must use the empty state"
                    );
                    let fresh = known.len() as u8 + 1;
                    Phone::Value {
                        suffix: *known.entry(raw.read()).or_insert(fresh),
                    }
                }
            };
            Ok(Contact {
                identity: Identity {
                    account: 1,
                    contact: 101 + index as u16,
                },
                phone,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let ids = contacts
        .iter()
        .map(|contact| contact.identity)
        .collect::<Vec<_>>();
    let failure_signature = match failure {
        FailureReport::Confirmed { sync, position } => Failure::ConfirmedMissingIdentity {
            sync,
            identity: *ids
                .get(position)
                .context("missing contact must be one of the selected records")?,
        },
        FailureReport::Count { sync, count } => Failure::ReportedMissingCount { sync, count },
    };
    let manifest = Manifest {
        version: super::VERSION,
        case: name,
        source: Source::HubspotContacts {
            connector_version: 1,
        },
        permitted_fields: vec![Field::Account, Field::Contact, Field::Phone],
        required: Relationships {
            distinct_identities: ids.len(),
            phone_equality_groups: equality_groups(contacts.iter()),
        },
        provenance: Origins {
            identities: Provenance::Generated,
            phone_equality: Provenance::Derived,
            page_boundaries: Provenance::Generated,
            failure_signature: Provenance::Derived,
        },
    };
    let fixtures = Fixtures {
        pages: contacts
            .chunks(2)
            .map(|page| Page {
                contacts: page.to_vec(),
            })
            .collect(),
    };
    let expect = Expectations {
        repeat: 2,
        identities_after_each_sync: vec![ids.clone(), ids],
        failure_signature,
    };
    let case = Case {
        manifest,
        fixtures,
        expect,
    };
    case.validate()?;
    Ok(CaseFiles {
        manifest: json_file(&case.manifest)?, fixtures: json_file(&case.fixtures)?, expect: json_file(&case.expect)?,
        notes: b"# CRM regression case\n\nSynthetic identities and phone values preserve exact nonempty phone equality.\nPage boundaries are generated. The owner supplied the failure signature.\nThis case does not establish live pagination or phone normalization behavior.\n".to_vec(),
    })
}

fn json_file(value: &impl serde::Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> CapturedPhone {
        CapturedPhone::Value(Secret::new(text.into()))
    }

    #[test]
    fn preserve_exact_relationships_without_sharing_source_values() {
        let case = build(
            "crm-sync".into(),
            &[
                value("synthetic-raw-phone"),
                value("synthetic-raw-other"),
                value("synthetic-raw-phone"),
                value("synthetic-raw-phone "),
            ],
            FailureReport::Confirmed {
                sync: 1,
                position: 0,
            },
        )
        .unwrap();
        let restored = Case::parse(&case.manifest, &case.fixtures, &case.expect).unwrap();
        assert_eq!(
            restored.manifest.required.phone_equality_groups,
            [vec![
                Identity {
                    account: 1,
                    contact: 101
                },
                Identity {
                    account: 1,
                    contact: 103
                }
            ]]
        );
        for bytes in [&case.manifest, &case.fixtures, &case.expect, &case.notes] {
            assert!(!String::from_utf8_lossy(bytes).contains("synthetic-raw"));
        }
        let next = build(
            "another".into(),
            &[value("different-raw-phone")],
            FailureReport::Count { sync: 1, count: 1 },
        )
        .unwrap();
        let next = Case::parse(&next.manifest, &next.fixtures, &next.expect).unwrap();
        assert!(matches!(
            next.contacts().next().unwrap().phone,
            Phone::Value { suffix: 1 }
        ));
    }

    #[test]
    fn missing_null_and_empty_remain_distinct() {
        let case = build(
            "crm-sync".into(),
            &[
                CapturedPhone::Missing,
                CapturedPhone::Null,
                CapturedPhone::Empty,
            ],
            FailureReport::Count { sync: 1, count: 1 },
        )
        .unwrap();
        let restored = Case::parse(&case.manifest, &case.fixtures, &case.expect).unwrap();
        assert!(restored.manifest.required.phone_equality_groups.is_empty());
        assert!(restored.contacts().map(|row| &row.phone).eq([
            &Phone::Missing {},
            &Phone::Null {},
            &Phone::Empty {}
        ]));
    }
}
