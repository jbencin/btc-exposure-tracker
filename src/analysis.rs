//! Turns raw scan results into a report: who is exposed, why, and how much.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::scan::{Origin, ScanResult, ScannedAddress};
use crate::wallet::{KeyId, ScriptType};

/// Whether an address's public key is visible on-chain, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Exposure {
    /// The key is still hidden behind a hash.
    Safe,
    /// The address has spent at least once, revealing its key in the input.
    Spent,
    /// Taproot outputs contain the (tweaked) public key directly.
    Taproot,
    /// Never spent from, but another address using the same key has.
    SharedKey { via: String },
}

impl Exposure {
    pub fn is_exposed(&self) -> bool {
        !matches!(self, Exposure::Safe)
    }

    pub fn kind(&self) -> ExposureKind {
        match self {
            Exposure::Safe => ExposureKind::Safe,
            Exposure::Spent => ExposureKind::Spent,
            Exposure::Taproot => ExposureKind::Taproot,
            Exposure::SharedKey { .. } => ExposureKind::SharedKey,
        }
    }
}

/// [`Exposure`] without its details, for grouping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureKind {
    Spent,
    Taproot,
    SharedKey,
    Safe,
}

impl ExposureKind {
    pub fn label(self) -> &'static str {
        match self {
            ExposureKind::Spent => "Exposed: spent from",
            ExposureKind::Taproot => "Exposed: taproot output",
            ExposureKind::SharedKey => "Exposed: key reused elsewhere",
            ExposureKind::Safe => "Not exposed",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AddressReport {
    pub address: String,
    pub script_type: ScriptType,
    /// Shortened extended key this address was derived from, if any.
    pub source: Option<String>,
    /// Derivation path below the extended key, e.g. `0/5`.
    pub path: Option<String>,
    pub balance_sat: u64,
    pub tx_count: u64,
    pub spent_txo_count: u64,
    pub has_unconfirmed: bool,
    pub exposure: Exposure,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Summary {
    /// Distinct addresses looked up, including unused ones found while scanning.
    pub addresses_checked: usize,
    pub addresses_used: usize,
    pub addresses_funded: usize,
    pub addresses_exposed: usize,
    pub addresses_exposed_funded: usize,
    pub total_sat: u64,
    pub exposed_sat: u64,
    pub safe_sat: u64,
    /// Share of the total balance held at exposed addresses, 0-100.
    pub exposed_pct: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Bucket {
    pub addresses: usize,
    pub total_sat: u64,
    pub exposed_sat: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub network: String,
    pub summary: Summary,
    pub by_script_type: BTreeMap<ScriptType, Bucket>,
    pub by_exposure: BTreeMap<ExposureKind, Bucket>,
    /// Sorted by balance, largest first.
    pub addresses: Vec<AddressReport>,
    pub notes: Vec<String>,
}

pub fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64 * 100.0
    }
}

pub fn build_report(network: &str, scan: ScanResult) -> Report {
    // Keys revealed by a spend, mapped to the address that revealed them.
    // Taproot spends are excluded: a key-path spend shows only the tweaked
    // output key, which says nothing about addresses of other types.
    let mut revealed: HashMap<KeyId, &str> = HashMap::new();
    for a in &scan.addresses {
        if let Some(key_id) = a.key_id {
            if a.stats.spent_count() > 0 && a.script_type != ScriptType::P2tr {
                revealed.entry(key_id).or_insert(&a.address);
            }
        }
    }

    let mut addresses: Vec<AddressReport> = scan
        .addresses
        .iter()
        .map(|a| AddressReport {
            address: a.address.clone(),
            script_type: a.script_type,
            source: match &a.origin {
                Origin::Derived { xpub, .. } => Some(xpub.clone()),
                Origin::Listed => None,
            },
            path: match &a.origin {
                Origin::Derived { chain, index, .. } => Some(format!("{chain}/{index}")),
                Origin::Listed => None,
            },
            balance_sat: a.stats.balance_sat(),
            tx_count: a.stats.tx_count(),
            spent_txo_count: a.stats.spent_count(),
            has_unconfirmed: a.stats.has_unconfirmed(),
            exposure: classify(a, &revealed),
        })
        .collect();
    addresses.sort_by(|a, b| {
        b.balance_sat
            .cmp(&a.balance_sat)
            .then_with(|| b.exposure.is_exposed().cmp(&a.exposure.is_exposed()))
            .then_with(|| a.address.cmp(&b.address))
    });

    let mut summary = Summary {
        addresses_checked: scan.lookups,
        ..Default::default()
    };
    let mut by_script_type: BTreeMap<ScriptType, Bucket> = BTreeMap::new();
    let mut by_exposure: BTreeMap<ExposureKind, Bucket> = BTreeMap::new();
    for a in &addresses {
        let exposed = a.exposure.is_exposed();
        let exposed_sat = if exposed { a.balance_sat } else { 0 };
        summary.addresses_used += usize::from(a.tx_count > 0);
        summary.addresses_funded += usize::from(a.balance_sat > 0);
        summary.addresses_exposed += usize::from(exposed);
        summary.addresses_exposed_funded += usize::from(exposed && a.balance_sat > 0);
        summary.total_sat += a.balance_sat;
        summary.exposed_sat += exposed_sat;
        for bucket in [
            by_script_type.entry(a.script_type).or_default(),
            by_exposure.entry(a.exposure.kind()).or_default(),
        ] {
            bucket.addresses += 1;
            bucket.total_sat += a.balance_sat;
            bucket.exposed_sat += exposed_sat;
        }
    }
    summary.safe_sat = summary.total_sat - summary.exposed_sat;
    summary.exposed_pct = percent(summary.exposed_sat, summary.total_sat);

    let mut notes = scan.notes;
    if addresses.iter().any(|a| a.has_unconfirmed) {
        notes.push("Balances include unconfirmed transactions.".to_string());
    }
    if addresses.iter().any(|a| {
        matches!(
            a.script_type,
            ScriptType::P2sh | ScriptType::P2wsh | ScriptType::Other
        )
    }) {
        notes.push(
            "Script-hash addresses are counted as exposed once spent from, since the spend \
             reveals the script and any keys in it."
                .to_string(),
        );
    }

    Report {
        network: network.to_string(),
        summary,
        by_script_type,
        by_exposure,
        addresses,
        notes,
    }
}

fn classify(a: &ScannedAddress, revealed: &HashMap<KeyId, &str>) -> Exposure {
    if a.stats.spent_count() > 0 {
        return Exposure::Spent;
    }
    // An unfunded taproot address has put nothing on-chain yet.
    if a.script_type == ScriptType::P2tr && a.stats.funded_count() > 0 {
        return Exposure::Taproot;
    }
    match a.key_id.and_then(|key_id| revealed.get(&key_id)) {
        Some(via) => Exposure::SharedKey {
            via: via.to_string(),
        },
        None => Exposure::Safe,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::esplora::{AddressStats, TxoStats};

    /// An address that received `funded` sats in one output and spent `spent`.
    fn address(
        name: &str,
        script_type: ScriptType,
        key: Option<u8>,
        funded: u64,
        spent: u64,
    ) -> ScannedAddress {
        ScannedAddress {
            address: name.to_string(),
            script_type,
            origin: Origin::Listed,
            key_id: key.map(|k| [k; 20]),
            stats: AddressStats {
                chain_stats: TxoStats {
                    funded_txo_count: u64::from(funded > 0),
                    funded_txo_sum: funded,
                    spent_txo_count: u64::from(spent > 0),
                    spent_txo_sum: spent,
                    tx_count: u64::from(funded > 0) + u64::from(spent > 0),
                },
                ..Default::default()
            },
        }
    }

    fn report(addresses: Vec<ScannedAddress>) -> Report {
        let lookups = addresses.len();
        build_report(
            "bitcoin",
            ScanResult {
                addresses,
                notes: vec![],
                lookups,
            },
        )
    }

    fn exposure<'a>(report: &'a Report, name: &str) -> &'a Exposure {
        &report
            .addresses
            .iter()
            .find(|a| a.address == name)
            .unwrap()
            .exposure
    }

    #[test]
    fn classifies_and_totals() {
        let r = report(vec![
            address("hodl", ScriptType::P2wpkh, Some(1), 6000, 0),
            address("reused", ScriptType::P2wpkh, Some(2), 5000, 2000),
            address("taproot", ScriptType::P2tr, Some(3), 1000, 0),
            address("emptied", ScriptType::P2pkh, Some(4), 700, 700),
            address("unused", ScriptType::P2pkh, Some(5), 0, 0),
        ]);

        assert_eq!(exposure(&r, "hodl"), &Exposure::Safe);
        assert_eq!(exposure(&r, "reused"), &Exposure::Spent);
        assert_eq!(exposure(&r, "taproot"), &Exposure::Taproot);
        assert_eq!(exposure(&r, "emptied"), &Exposure::Spent);
        assert_eq!(exposure(&r, "unused"), &Exposure::Safe);

        let s = &r.summary;
        assert_eq!(s.total_sat, 10_000);
        assert_eq!(s.exposed_sat, 4_000);
        assert_eq!(s.safe_sat, 6_000);
        assert_eq!(s.exposed_pct, 40.0);
        assert_eq!(s.addresses_used, 4);
        assert_eq!(s.addresses_funded, 3);
        assert_eq!(s.addresses_exposed, 3);
        assert_eq!(s.addresses_exposed_funded, 2);

        // Largest balance first.
        assert_eq!(r.addresses[0].address, "hodl");
        assert_eq!(r.by_script_type[&ScriptType::P2wpkh].total_sat, 9_000);
        assert_eq!(r.by_script_type[&ScriptType::P2wpkh].exposed_sat, 3_000);
        assert_eq!(r.by_exposure[&ExposureKind::Taproot].total_sat, 1_000);
        assert_eq!(r.by_exposure[&ExposureKind::Safe].addresses, 2);
    }

    #[test]
    fn a_spend_exposes_other_addresses_of_the_same_key() {
        let r = report(vec![
            address("legacy", ScriptType::P2pkh, Some(7), 100, 100),
            address("segwit", ScriptType::P2wpkh, Some(7), 900, 0),
            address("other-key", ScriptType::P2wpkh, Some(8), 500, 0),
            address("no-key-id", ScriptType::P2sh, None, 500, 0),
        ]);
        assert_eq!(
            exposure(&r, "segwit"),
            &Exposure::SharedKey {
                via: "legacy".to_string()
            }
        );
        assert_eq!(exposure(&r, "other-key"), &Exposure::Safe);
        assert_eq!(exposure(&r, "no-key-id"), &Exposure::Safe);
        assert_eq!(r.summary.exposed_sat, 900);
    }

    #[test]
    fn a_taproot_spend_does_not_expose_the_untweaked_key() {
        let r = report(vec![
            address("taproot", ScriptType::P2tr, Some(7), 100, 100),
            address("segwit", ScriptType::P2wpkh, Some(7), 900, 0),
        ]);
        assert_eq!(exposure(&r, "segwit"), &Exposure::Safe);
    }

    #[test]
    fn empty_wallet_has_zero_percent_exposed() {
        let r = report(vec![]);
        assert_eq!(r.summary.exposed_pct, 0.0);
        assert_eq!(r.summary, Summary::default());
    }
}
