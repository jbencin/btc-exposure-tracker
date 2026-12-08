//! Address discovery: turns user inputs into the set of addresses to report on.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use bitcoin::Network;
use futures::stream::{self, StreamExt, TryStreamExt};

use crate::esplora::{AddressStats, ChainSource};
use crate::wallet::{classify_address, derive_address, Input, KeyId, ScriptType, XpubInput};

pub struct ScanConfig {
    pub network: Network,
    /// Stop scanning a chain after this many consecutive unused addresses.
    pub gap_limit: u32,
    /// How many receive addresses to check when deciding whether an extended
    /// key is used with a given script type at all.
    pub probe_depth: u32,
    /// Maximum simultaneous API requests.
    pub concurrency: usize,
    /// Script types to scan for every extended key, skipping detection.
    pub forced_types: Vec<ScriptType>,
    /// Suppress progress messages on stderr.
    pub quiet: bool,
}

/// How an address came to be in the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Given directly by the user.
    Listed,
    /// Derived from an extended key at `<chain>/<index>`.
    Derived {
        xpub: String,
        chain: u32,
        index: u32,
    },
}

#[derive(Clone, Debug)]
pub struct ScannedAddress {
    pub address: String,
    pub script_type: ScriptType,
    pub origin: Origin,
    /// `hash160` of the controlling public key, when it can be known.
    pub key_id: Option<KeyId>,
    pub stats: AddressStats,
}

#[derive(Debug, Default)]
pub struct ScanResult {
    /// Every listed address, plus every *used* address derived from an xpub.
    pub addresses: Vec<ScannedAddress>,
    /// Things the user should know about how the scan went.
    pub notes: Vec<String>,
    /// Number of distinct addresses looked up.
    pub lookups: usize,
}

pub struct Scanner<'a, S> {
    source: &'a S,
    config: ScanConfig,
    secp: Secp256k1<VerifyOnly>,
    /// Lookups already made, so probing and scanning never repeat a request.
    cache: HashMap<String, AddressStats>,
}

const CHAINS: [(u32, &str); 2] = [(0, "receive"), (1, "change")];

impl<'a, S: ChainSource> Scanner<'a, S> {
    pub fn new(source: &'a S, config: ScanConfig) -> Self {
        Self {
            source,
            config,
            secp: Secp256k1::verification_only(),
            cache: HashMap::new(),
        }
    }

    pub async fn scan(mut self, inputs: &[Input]) -> Result<ScanResult> {
        let mut result = ScanResult::default();
        let mut seen = HashSet::new();

        // Extended keys first: a derived address knows its key and path, so it
        // should win over the same address also given as a bare string.
        for input in inputs {
            if let Input::Xpub(xpub) = input {
                for found in self.scan_xpub(xpub, &mut result.notes).await? {
                    if seen.insert(found.address.clone()) {
                        result.addresses.push(found);
                    }
                }
            }
        }

        let listed: Vec<_> = inputs
            .iter()
            .filter_map(|input| match input {
                Input::Address(address) => Some(address),
                Input::Xpub(_) => None,
            })
            .filter(|address| seen.insert(address.to_string()))
            .collect();
        if !listed.is_empty() {
            self.progress(&format!("Looking up {} listed address(es)", listed.len()));
            let strings: Vec<String> = listed.iter().map(|a| a.to_string()).collect();
            let stats = self.fetch_many(&strings).await?;
            for ((address, string), stats) in listed.into_iter().zip(strings).zip(stats) {
                let (script_type, key_id) = classify_address(address);
                result.addresses.push(ScannedAddress {
                    address: string,
                    script_type,
                    origin: Origin::Listed,
                    key_id,
                    stats,
                });
            }
        }

        result.lookups = self.cache.len();
        Ok(result)
    }

    async fn scan_xpub(
        &mut self,
        input: &XpubInput,
        notes: &mut Vec<String>,
    ) -> Result<Vec<ScannedAddress>> {
        let label = &input.label;
        // An explicit --script-type wins, then a ypub/zpub style prefix.
        // A plain xpub says nothing about its script type, so probe them all.
        let (candidates, probe): (Vec<ScriptType>, bool) = if !self.config.forced_types.is_empty() {
            (self.config.forced_types.clone(), false)
        } else if let Some(hinted) = input.hinted {
            (vec![hinted], false)
        } else {
            (ScriptType::DERIVABLE.to_vec(), true)
        };

        let mut found = Vec::new();
        let mut active = Vec::new();
        for script_type in candidates {
            if probe && !self.probe(input, script_type).await? {
                continue;
            }
            active.push(script_type.label());
            for (chain, chain_name) in CHAINS {
                self.progress(&format!(
                    "Scanning {label} {script_type} {chain_name} chain"
                ));
                found.extend(self.scan_chain(input, script_type, chain).await?);
            }
        }

        if probe {
            notes.push(if active.is_empty() {
                format!(
                    "{label}: no history in the first {} receive addresses of any script type. \
                     If this wallet is in use, try --probe-depth or --script-type.",
                    self.config.probe_depth
                )
            } else {
                format!(
                    "{label}: detected script type(s) {} by probing the first {} receive \
                     addresses of each type.",
                    active.join(", "),
                    self.config.probe_depth
                )
            });
        } else if found.is_empty() {
            notes.push(format!("{label}: no used addresses found."));
        }
        Ok(found)
    }

    /// Does this key have any history under `script_type`?
    async fn probe(&mut self, input: &XpubInput, script_type: ScriptType) -> Result<bool> {
        self.progress(&format!(
            "Probing {} for {script_type} history",
            input.label
        ));
        let addresses = self.derive_range(input, script_type, 0, 0..self.config.probe_depth)?;
        let strings: Vec<String> = addresses.into_iter().map(|(a, _)| a).collect();
        let stats = self.fetch_many(&strings).await?;
        Ok(stats.iter().any(AddressStats::is_used))
    }

    /// Standard gap-limit scan of one chain: keep going until `gap_limit`
    /// consecutive addresses past the last used one are all unused.
    async fn scan_chain(
        &mut self,
        input: &XpubInput,
        script_type: ScriptType,
        chain: u32,
    ) -> Result<Vec<ScannedAddress>> {
        let gap = self.config.gap_limit;
        let mut used = Vec::new();
        let mut next = 0u32;
        let mut horizon = gap; // one past the last index we currently need to check
        while next < horizon {
            let derived = self.derive_range(input, script_type, chain, next..horizon)?;
            let strings: Vec<String> = derived.iter().map(|(a, _)| a.clone()).collect();
            let stats = self.fetch_many(&strings).await?;
            for (offset, ((address, key_id), stats)) in derived.into_iter().zip(stats).enumerate() {
                if !stats.is_used() {
                    continue;
                }
                let index = next + offset as u32;
                horizon = index + 1 + gap;
                used.push(ScannedAddress {
                    address,
                    script_type,
                    origin: Origin::Derived {
                        xpub: input.label.clone(),
                        chain,
                        index,
                    },
                    key_id: Some(key_id),
                    stats,
                });
            }
            next += strings.len() as u32;
        }
        Ok(used)
    }

    fn derive_range(
        &self,
        input: &XpubInput,
        script_type: ScriptType,
        chain: u32,
        range: std::ops::Range<u32>,
    ) -> Result<Vec<(String, KeyId)>> {
        range
            .map(|index| {
                let derived = derive_address(
                    &self.secp,
                    &input.xpub,
                    script_type,
                    chain,
                    index,
                    self.config.network,
                )?;
                Ok((derived.address.to_string(), derived.key_id))
            })
            .collect()
    }

    /// Looks up many addresses concurrently, returning stats in input order.
    async fn fetch_many(&mut self, addresses: &[String]) -> Result<Vec<AddressStats>> {
        let source = self.source;
        let missing: Vec<&String> = addresses
            .iter()
            .filter(|a| !self.cache.contains_key(*a))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let fetched: Vec<(String, AddressStats)> = stream::iter(missing)
            .map(|address| async move {
                let stats = source.address_stats(address).await?;
                anyhow::Ok((address.clone(), stats))
            })
            .buffer_unordered(self.config.concurrency.max(1))
            .try_collect()
            .await?;
        self.cache.extend(fetched);
        Ok(addresses.iter().map(|a| self.cache[a]).collect())
    }

    fn progress(&self, message: &str) {
        if !self.config.quiet {
            eprintln!("{message}...");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::esplora::TxoStats;
    use crate::wallet::parse_input;
    use std::cell::RefCell;

    const ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    const XPUB: &str = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";

    /// In-memory chain: any address not listed is unused.
    #[derive(Default)]
    struct FakeChain {
        used: HashMap<String, AddressStats>,
        requests: RefCell<Vec<String>>,
    }

    impl ChainSource for FakeChain {
        async fn address_stats(&self, address: &str) -> Result<AddressStats> {
            self.requests.borrow_mut().push(address.to_string());
            Ok(self.used.get(address).copied().unwrap_or_default())
        }
    }

    fn received(sats: u64) -> AddressStats {
        AddressStats {
            chain_stats: TxoStats {
                funded_txo_count: 1,
                funded_txo_sum: sats,
                tx_count: 1,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn config(gap_limit: u32) -> ScanConfig {
        ScanConfig {
            network: Network::Bitcoin,
            gap_limit,
            probe_depth: 3,
            concurrency: 4,
            forced_types: vec![],
            quiet: true,
        }
    }

    fn derive(key: &str, t: ScriptType, chain: u32, index: u32) -> String {
        let Input::Xpub(x) = parse_input(key, Network::Bitcoin).unwrap() else {
            panic!()
        };
        let secp = Secp256k1::verification_only();
        derive_address(&secp, &x.xpub, t, chain, index, Network::Bitcoin)
            .unwrap()
            .address
            .to_string()
    }

    fn indexes(result: &ScanResult, chain: u32) -> Vec<u32> {
        result
            .addresses
            .iter()
            .filter_map(|a| match a.origin {
                Origin::Derived {
                    chain: c, index, ..
                } if c == chain => Some(index),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn gap_limit_extends_past_each_used_address() {
        let mut chain = FakeChain::default();
        // Used receive indexes 0, 4 and 8, with a gap limit of 5: each one is
        // within reach of the last. Index 14 is exactly one gap too far.
        for index in [0, 4, 8, 14] {
            chain
                .used
                .insert(derive(ZPUB, ScriptType::P2wpkh, 0, index), received(1000));
        }
        chain
            .used
            .insert(derive(ZPUB, ScriptType::P2wpkh, 1, 2), received(500));

        let inputs = [parse_input(ZPUB, Network::Bitcoin).unwrap()];
        let result = Scanner::new(&chain, config(5)).scan(&inputs).await.unwrap();

        assert_eq!(indexes(&result, 0), vec![0, 4, 8]);
        assert_eq!(indexes(&result, 1), vec![2]);
        // Receive: indexes 0..=13. Change: indexes 0..=7. A zpub is not probed.
        assert_eq!(result.lookups, 14 + 8);
        assert_eq!(chain.requests.borrow().len(), 14 + 8);
        assert!(result.addresses.iter().all(|a| a.key_id.is_some()));
    }

    #[tokio::test]
    async fn plain_xpub_is_probed_and_only_active_types_are_scanned() {
        let mut chain = FakeChain::default();
        chain
            .used
            .insert(derive(XPUB, ScriptType::P2pkh, 0, 1), received(1000));
        chain
            .used
            .insert(derive(XPUB, ScriptType::P2tr, 0, 0), received(2000));
        // Beyond the probe depth of 3, so nested SegWit is (by design) missed.
        chain
            .used
            .insert(derive(XPUB, ScriptType::P2shP2wpkh, 0, 3), received(9));

        let inputs = [parse_input(XPUB, Network::Bitcoin).unwrap()];
        let result = Scanner::new(&chain, config(5)).scan(&inputs).await.unwrap();

        let types: Vec<_> = result.addresses.iter().map(|a| a.script_type).collect();
        assert_eq!(types, vec![ScriptType::P2pkh, ScriptType::P2tr]);
        assert!(
            result.notes[0].contains("P2PKH, P2TR"),
            "{:?}",
            result.notes
        );

        // No address is ever requested twice, despite probe and scan overlapping.
        let requests = chain.requests.borrow();
        let unique: HashSet<_> = requests.iter().collect();
        assert_eq!(unique.len(), requests.len());
        // Two inactive types cost only the probe: 3 lookups each.
        // P2PKH: receive 0..=6, change 0..=4. P2TR: receive 0..=5, change 0..=4.
        assert_eq!(requests.len(), 3 + 3 + (7 + 5) + (6 + 5));
    }

    #[tokio::test]
    async fn forced_script_type_skips_probing() {
        let mut chain = FakeChain::default();
        chain
            .used
            .insert(derive(XPUB, ScriptType::P2shP2wpkh, 0, 3), received(9));
        let mut config = config(5);
        config.forced_types = vec![ScriptType::P2shP2wpkh];

        let inputs = [parse_input(XPUB, Network::Bitcoin).unwrap()];
        let result = Scanner::new(&chain, config).scan(&inputs).await.unwrap();
        assert_eq!(indexes(&result, 0), vec![3]);
    }

    #[tokio::test]
    async fn listed_addresses_are_kept_even_if_unused_and_deduplicated() {
        let mut chain = FakeChain::default();
        let derived = derive(ZPUB, ScriptType::P2wpkh, 0, 0);
        chain.used.insert(derived.clone(), received(1000));
        let unused = derive(XPUB, ScriptType::P2pkh, 0, 0);

        let inputs = [
            parse_input(&unused, Network::Bitcoin).unwrap(),
            parse_input(&unused, Network::Bitcoin).unwrap(),
            parse_input(&derived, Network::Bitcoin).unwrap(),
            parse_input(ZPUB, Network::Bitcoin).unwrap(),
        ];
        let result = Scanner::new(&chain, config(5)).scan(&inputs).await.unwrap();

        assert_eq!(result.addresses.len(), 2);
        // The xpub-derived copy wins over the bare duplicate.
        assert!(matches!(result.addresses[0].origin, Origin::Derived { .. }));
        assert_eq!(result.addresses[1].address, unused);
        assert_eq!(result.addresses[1].origin, Origin::Listed);
        assert!(!result.addresses[1].stats.is_used());
    }
}
