mod demo;
mod reader;
pub(crate) mod release;
mod replay;
mod transform;
pub(crate) use transform::{
    CapturedPhone, FailureReport, MAX_CAPTURE_CONTACTS, build as transform_capture,
};
mod verify;
pub use replay::run as run_replay;
pub use verify::run as verify_replay;

pub use demo::run_demo;

use crate::protocol::Reply;
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const VERSION: u16 = 1;
const JSON_LIMIT: u64 = 32 * 1024;
const README_LIMIT: u64 = 8 * 1024;
const MAX_CONTACTS: usize = 32;
const MAX_PAGES: usize = 8;
const MAX_SYNCS: usize = 5;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    version: u16,
    case: String,
    source: Source,
    permitted_fields: Vec<Field>,
    required: Relationships,
    provenance: Origins,
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Source {
    Synthetic {},
    HubspotContacts { connector_version: u16 },
}

#[derive(Clone, Copy, Deserialize, Serialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Field {
    Account,
    Contact,
    Phone,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Origins {
    identities: Provenance,
    phone_equality: Provenance,
    page_boundaries: Provenance,
    failure_signature: Provenance,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Provenance {
    Observed,
    Derived,
    Generated,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Relationships {
    distinct_identities: usize,
    phone_equality_groups: Vec<Vec<Identity>>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Identity {
    account: u16,
    contact: u16,
}

impl Identity {
    fn valid(self) -> bool {
        (1..=999).contains(&self.account) && (1..=999).contains(&self.contact)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Fixtures {
    pages: Vec<Page>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Page {
    contacts: Vec<Contact>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Contact {
    identity: Identity,
    phone: Phone,
}

#[derive(Clone, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Phone {
    Missing {},
    Null {},
    Empty {},
    Value { suffix: u8 },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Expectations {
    repeat: usize,
    identities_after_each_sync: Vec<Vec<Identity>>,
    failure_signature: Failure,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Failure {
    ConfirmedMissingIdentity { sync: usize, identity: Identity },
    ReportedMissingCount { sync: usize, count: usize },
}

struct Case {
    manifest: Manifest,
    fixtures: Fixtures,
    expect: Expectations,
}

pub fn inspect(path: &Path) -> Result<Reply> {
    let case = Case::load(path)?;
    Ok(Reply::data(
        "case_validated",
        json!({
            "case": case.manifest.case,
            "version": case.manifest.version,
            "source": case.manifest.source,
            "pages": case.fixtures.pages.len(),
            "relationships": case.manifest.required,
            "provenance": case.manifest.provenance,
            "expectedIdentitiesAfterEachSync": case.expect.identities_after_each_sync,
            "failureSignature": case.expect.failure_signature,
            "repeat": case.expect.repeat,
        }),
    ))
}

pub(crate) struct CaseFiles {
    manifest: Vec<u8>,
    fixtures: Vec<u8>,
    expect: Vec<u8>,
    notes: Vec<u8>,
}

impl CaseFiles {
    pub(crate) fn documents(&self) -> [(&'static str, &[u8]); 4] {
        [
            ("case.json", &self.manifest),
            ("fixtures.json", &self.fixtures),
            ("expect.json", &self.expect),
            ("README.md", &self.notes),
        ]
    }

    fn read(path: &Path) -> Result<Self> {
        let directory = reader::directory(path)?;
        Ok(Self {
            manifest: reader::read(&directory, "case.json", JSON_LIMIT)?,
            fixtures: reader::read(&directory, "fixtures.json", JSON_LIMIT)?,
            expect: reader::read(&directory, "expect.json", JSON_LIMIT)?,
            notes: reader::read(&directory, "README.md", README_LIMIT)?,
        })
    }
}

impl Case {
    fn load(path: &Path) -> Result<Self> {
        let files = CaseFiles::read(path)?;
        Self::parse(&files.manifest, &files.fixtures, &files.expect)
    }

    fn parse(manifest: &[u8], fixtures: &[u8], expect: &[u8]) -> Result<Self> {
        let manifest: Manifest = parse(manifest, "case.json")?;
        ensure!(
            manifest.version == VERSION,
            "unsupported case format version"
        );
        let case = Self {
            manifest,
            fixtures: parse(fixtures, "fixtures.json")?,
            expect: parse(expect, "expect.json")?,
        };
        case.validate()?;
        Ok(case)
    }

    fn validate(&self) -> Result<()> {
        let manifest = &self.manifest;
        validate_name(&manifest.case)?;
        let fields = manifest
            .permitted_fields
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        ensure!(
            manifest.permitted_fields.len() == 3
                && fields == BTreeSet::from([Field::Account, Field::Contact, Field::Phone]),
            "invalid CRM field allowlist"
        );
        let origin = &manifest.provenance;
        ensure!(
            origin.identities == Provenance::Generated
                && origin.page_boundaries == Provenance::Generated,
            "CRM fixture identities and page boundaries must be generated"
        );
        match manifest.source {
            Source::Synthetic {} => ensure!(
                origin.phone_equality == Provenance::Generated
                    && origin.failure_signature == Provenance::Generated,
                "synthetic CRM cases require generated provenance"
            ),
            Source::HubspotContacts { connector_version } => {
                ensure!(connector_version > 0, "invalid capture connector version");
                ensure!(
                    origin.phone_equality == Provenance::Derived
                        && matches!(
                            origin.failure_signature,
                            Provenance::Observed | Provenance::Derived
                        ),
                    "captured CRM cases require derived equality and reported failure provenance"
                );
            }
        }
        ensure!(
            (1..=MAX_PAGES).contains(&self.fixtures.pages.len())
                && self
                    .fixtures
                    .pages
                    .iter()
                    .all(|page| !page.contacts.is_empty()),
            "invalid page count or empty CRM page"
        );
        let contacts: Vec<_> = self.contacts().collect();
        ensure!(
            (1..=MAX_CONTACTS).contains(&contacts.len()),
            "CRM case must contain 1 to 32 contacts"
        );
        let identities = contacts
            .iter()
            .map(|row| row.identity)
            .collect::<BTreeSet<_>>();
        ensure!(
            identities.len() == contacts.len() && identities.iter().all(|id| id.valid()),
            "fixture identities must be distinct bounded synthetic IDs"
        );
        ensure!(
            contacts
                .iter()
                .all(|row| !matches!(row.phone, Phone::Value { suffix } if suffix >= 100)),
            "phone value must be a fictional suffix from 0 to 99"
        );
        ensure!(
            manifest.required.distinct_identities == identities.len(),
            "distinct identity count does not match the fixtures"
        );
        let mut declared_groups = manifest.required.phone_equality_groups.clone();
        for group in &mut declared_groups {
            group.sort_unstable();
        }
        declared_groups.sort_unstable();
        ensure!(
            declared_groups == equality_groups(self.contacts()),
            "phone equality groups do not match the fixtures"
        );
        self.expect.validate(&identities)
    }

    fn contacts(&self) -> impl Iterator<Item = &Contact> {
        self.fixtures.pages.iter().flat_map(|page| &page.contacts)
    }
}

impl Expectations {
    fn validate(&self, identities: &BTreeSet<Identity>) -> Result<()> {
        ensure!(
            (2..=MAX_SYNCS).contains(&self.repeat)
                && self.identities_after_each_sync.len() == self.repeat,
            "expected identities must cover 2 to 5 syncs"
        );
        for sync in &self.identities_after_each_sync {
            ensure!(
                sync.len() == identities.len()
                    && sync.iter().copied().collect::<BTreeSet<_>>() == *identities,
                "expected identity sets must match the fixtures exactly after every sync"
            );
        }
        let (sync, valid) = match self.failure_signature {
            Failure::ConfirmedMissingIdentity { sync, identity } => {
                (sync, identities.contains(&identity))
            }
            Failure::ReportedMissingCount { sync, count } => {
                (sync, (1..=identities.len()).contains(&count))
            }
        };
        ensure!(
            valid && (1..=self.repeat).contains(&sync),
            "failure signature must refer to a valid sync and expected identity or count"
        );
        Ok(())
    }
}

fn equality_groups<'a>(contacts: impl Iterator<Item = &'a Contact>) -> Vec<Vec<Identity>> {
    let mut groups = BTreeMap::<u8, Vec<Identity>>::new();
    for contact in contacts {
        if let Phone::Value { suffix } = contact.phone {
            groups.entry(suffix).or_default().push(contact.identity);
        }
    }
    let mut groups: Vec<_> = groups
        .into_values()
        .filter(|group| group.len() > 1)
        .collect();
    for group in &mut groups {
        group.sort_unstable();
    }
    groups.sort_unstable();
    groups
}

fn parse<T: DeserializeOwned>(bytes: &[u8], name: &str) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| anyhow!("{name} does not match the CRM case schema"))
}

pub(crate) fn validate_name(name: &str) -> Result<()> {
    ensure!(
        (1..=48).contains(&name.len())
            && name.as_bytes()[0].is_ascii_lowercase()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "case name must be a bounded lowercase identifier"
    );
    Ok(())
}
