//! Input parsing (extended public keys and addresses) and address derivation.

use std::fmt;

use anyhow::{anyhow, bail, Context, Result};
use bitcoin::address::NetworkUnchecked;
use bitcoin::bip32::{ChildNumber, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use bitcoin::{base58, Address, AddressType, CompressedPublicKey, Network, NetworkKind};
use serde::Serialize;

/// `hash160(pubkey)`: identifies a key across the address types that commit to it.
pub type KeyId = [u8; 20];

/// The kind of output script an address pays to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, clap::ValueEnum)]
pub enum ScriptType {
    /// Legacy pay-to-pubkey-hash (`1...`)
    #[value(name = "legacy", alias = "p2pkh")]
    P2pkh,
    /// SegWit nested in P2SH (`3...`)
    #[value(name = "nested-segwit", alias = "p2sh-p2wpkh")]
    P2shP2wpkh,
    /// Native SegWit v0 (`bc1q...`)
    #[value(name = "native-segwit", alias = "p2wpkh")]
    P2wpkh,
    /// Taproot (`bc1p...`)
    #[value(name = "taproot", alias = "p2tr")]
    P2tr,
    /// A P2SH address whose redeem script is unknown (only from address lists)
    #[value(skip)]
    P2sh,
    /// Pay-to-witness-script-hash (only from address lists)
    #[value(skip)]
    P2wsh,
    /// Anything else
    #[value(skip)]
    Other,
}

impl ScriptType {
    /// The single-key types that can be derived from an extended public key.
    pub const DERIVABLE: [ScriptType; 4] = [
        ScriptType::P2pkh,
        ScriptType::P2shP2wpkh,
        ScriptType::P2wpkh,
        ScriptType::P2tr,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ScriptType::P2pkh => "P2PKH",
            ScriptType::P2shP2wpkh => "P2SH-P2WPKH",
            ScriptType::P2wpkh => "P2WPKH",
            ScriptType::P2tr => "P2TR",
            ScriptType::P2sh => "P2SH",
            ScriptType::P2wsh => "P2WSH",
            ScriptType::Other => "other",
        }
    }
}

impl Serialize for ScriptType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.label())
    }
}

impl fmt::Display for ScriptType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// An account-level extended public key supplied by the user.
#[derive(Clone, Debug)]
pub struct XpubInput {
    pub xpub: Xpub,
    /// Shortened form of what the user typed, safe to show in reports.
    pub label: String,
    /// Script type implied by a SLIP-132 prefix (`ypub`, `zpub`, ...), if any.
    pub hinted: Option<ScriptType>,
}

#[derive(Clone, Debug)]
pub enum Input {
    Xpub(XpubInput),
    Address(Address),
}

/// SLIP-132 version bytes: (version, is_mainnet, implied script type).
const PUBLIC_VERSIONS: [([u8; 4], bool, Option<ScriptType>); 6] = [
    ([0x04, 0x88, 0xB2, 0x1E], true, None), // xpub
    ([0x04, 0x9D, 0x7C, 0xB2], true, Some(ScriptType::P2shP2wpkh)), // ypub
    ([0x04, 0xB2, 0x47, 0x46], true, Some(ScriptType::P2wpkh)), // zpub
    ([0x04, 0x35, 0x87, 0xCF], false, None), // tpub
    (
        [0x04, 0x4A, 0x52, 0x62],
        false,
        Some(ScriptType::P2shP2wpkh),
    ), // upub
    ([0x04, 0x5F, 0x1C, 0xF6], false, Some(ScriptType::P2wpkh)), // vpub
];

/// Multisig variants (Ypub, Zpub, Upub, Vpub): one key of several, so not trackable alone.
const MULTISIG_VERSIONS: [[u8; 4]; 4] = [
    [0x02, 0x95, 0xB4, 0x3F],
    [0x02, 0xAA, 0x7E, 0xD3],
    [0x02, 0x42, 0x89, 0xEF],
    [0x02, 0x57, 0x54, 0x83],
];

/// Extended *private* key versions (xprv, yprv, zprv, tprv, uprv, vprv).
const PRIVATE_VERSIONS: [[u8; 4]; 6] = [
    [0x04, 0x88, 0xAD, 0xE4],
    [0x04, 0x9D, 0x78, 0x78],
    [0x04, 0xB2, 0x43, 0x0C],
    [0x04, 0x35, 0x83, 0x94],
    [0x04, 0x4A, 0x4E, 0x28],
    [0x04, 0x5F, 0x18, 0xBC],
];

const XPUB_VERSION: [u8; 4] = [0x04, 0x88, 0xB2, 0x1E];
const TPUB_VERSION: [u8; 4] = [0x04, 0x35, 0x87, 0xCF];

/// Parses one user-supplied token as either an extended public key or an address.
pub fn parse_input(token: &str, network: Network) -> Result<Input> {
    let token = token.trim();
    // Extended keys are 78 bytes of base58check; nothing else we accept is.
    if let Ok(data) = base58::decode_check(token) {
        if data.len() == 78 {
            return parse_extended_key(token, data, network).map(Input::Xpub);
        }
    }
    let address = token
        .parse::<Address<NetworkUnchecked>>()
        .map_err(|e| anyhow!("not a valid address or extended public key: {e}"))?
        .require_network(network)
        .with_context(|| format!("address is not valid for {network}"))?;
    Ok(Input::Address(address))
}

fn parse_extended_key(token: &str, mut data: Vec<u8>, network: Network) -> Result<XpubInput> {
    let version: [u8; 4] = data[..4].try_into().expect("length checked");
    if PRIVATE_VERSIONS.contains(&version) {
        bail!(
            "this is an extended PRIVATE key. Never share it; \
             export the extended public key (xpub) from your wallet instead"
        );
    }
    if MULTISIG_VERSIONS.contains(&version) {
        bail!("multisig extended keys (Ypub/Zpub/Upub/Vpub) are not supported");
    }
    let (_, is_mainnet, hinted) = PUBLIC_VERSIONS
        .iter()
        .find(|(v, _, _)| *v == version)
        .ok_or_else(|| anyhow!("unrecognised extended key version"))?;
    let wants_mainnet = NetworkKind::from(network).is_mainnet();
    if *is_mainnet != wants_mainnet {
        bail!("extended key is for a different network than {network} (see --network)");
    }
    // rust-bitcoin only understands the xpub/tpub versions, so normalise the
    // SLIP-132 prefix; the key material that follows is identical.
    data[..4].copy_from_slice(if *is_mainnet {
        &XPUB_VERSION
    } else {
        &TPUB_VERSION
    });
    let xpub = Xpub::decode(&data).context("invalid extended public key")?;
    Ok(XpubInput {
        xpub,
        label: shorten(token),
        hinted: *hinted,
    })
}

/// `zpub6rFR7…tZYs`: enough to recognise a key without printing all of it.
fn shorten(s: &str) -> String {
    if s.len() <= 16 {
        return s.to_string();
    }
    format!("{}…{}", &s[..8], &s[s.len() - 4..])
}

/// An address derived from an extended public key.
#[derive(Clone, Debug)]
pub struct Derived {
    pub address: Address,
    pub key_id: KeyId,
}

/// Derives the address at `<xpub>/<chain>/<index>` for the given script type.
///
/// `chain` is 0 for receive addresses and 1 for change, per BIP-44.
pub fn derive_address(
    secp: &Secp256k1<VerifyOnly>,
    xpub: &Xpub,
    script_type: ScriptType,
    chain: u32,
    index: u32,
    network: Network,
) -> Result<Derived> {
    let path = [
        ChildNumber::from_normal_idx(chain)?,
        ChildNumber::from_normal_idx(index)?,
    ];
    let child = xpub.derive_pub(secp, &path)?;
    let pubkey = CompressedPublicKey(child.public_key);
    let address = match script_type {
        ScriptType::P2pkh => Address::p2pkh(pubkey, network),
        ScriptType::P2shP2wpkh => Address::p2shwpkh(&pubkey, network),
        ScriptType::P2wpkh => Address::p2wpkh(&pubkey, network),
        ScriptType::P2tr => Address::p2tr(secp, child.public_key.into(), None, network),
        other => bail!("cannot derive {other} addresses from an extended public key"),
    };
    Ok(Derived {
        address,
        key_id: pubkey.pubkey_hash().to_byte_array(),
    })
}

/// Classifies a bare address and, where the address itself commits to
/// `hash160(pubkey)`, extracts that hash so key reuse can be detected.
pub fn classify_address(address: &Address) -> (ScriptType, Option<KeyId>) {
    match address.address_type() {
        Some(AddressType::P2pkh) => (
            ScriptType::P2pkh,
            address.pubkey_hash().map(|h| h.to_byte_array()),
        ),
        Some(AddressType::P2wpkh) => (
            ScriptType::P2wpkh,
            address
                .witness_program()
                .and_then(|p| KeyId::try_from(p.program().as_bytes()).ok()),
        ),
        Some(AddressType::P2sh) => (ScriptType::P2sh, None),
        Some(AddressType::P2wsh) => (ScriptType::P2wsh, None),
        Some(AddressType::P2tr) => (ScriptType::P2tr, None),
        _ => (ScriptType::Other, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Account-level keys for the BIP-39 test mnemonic "abandon ... about",
    // taken from the test vectors in BIPs 44/49/84/86.
    const BIP44_XPUB: &str = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
    const BIP84_ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    const BIP86_XPUB: &str = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
    const BIP49_UPUB: &str = "upub5EFU65HtV5TeiSHmZZm7FUffBGy8UKeqp7vw43jYbvZPpoVsgU93oac7Wk3u6moKegAEWtGNF8DehrnHtv21XXEMYRUocHqguyjknFHYfgY";

    fn xpub(s: &str, network: Network) -> XpubInput {
        match parse_input(s, network).unwrap() {
            Input::Xpub(x) => x,
            Input::Address(_) => panic!("expected an extended key"),
        }
    }

    fn addr(input: &XpubInput, t: ScriptType, chain: u32, index: u32, n: Network) -> String {
        let secp = Secp256k1::verification_only();
        derive_address(&secp, &input.xpub, t, chain, index, n)
            .unwrap()
            .address
            .to_string()
    }

    #[test]
    fn derives_bip44_legacy() {
        let x = xpub(BIP44_XPUB, Network::Bitcoin);
        assert_eq!(x.hinted, None);
        assert_eq!(
            addr(&x, ScriptType::P2pkh, 0, 0, Network::Bitcoin),
            "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
        );
    }

    #[test]
    fn derives_bip84_native_segwit_from_zpub() {
        let x = xpub(BIP84_ZPUB, Network::Bitcoin);
        assert_eq!(x.hinted, Some(ScriptType::P2wpkh));
        assert_eq!(
            addr(&x, ScriptType::P2wpkh, 0, 0, Network::Bitcoin),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        assert_eq!(
            addr(&x, ScriptType::P2wpkh, 0, 1, Network::Bitcoin),
            "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"
        );
        assert_eq!(
            addr(&x, ScriptType::P2wpkh, 1, 0, Network::Bitcoin),
            "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"
        );
    }

    #[test]
    fn derives_bip86_taproot() {
        let x = xpub(BIP86_XPUB, Network::Bitcoin);
        assert_eq!(
            addr(&x, ScriptType::P2tr, 0, 0, Network::Bitcoin),
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
        );
        assert_eq!(
            addr(&x, ScriptType::P2tr, 1, 0, Network::Bitcoin),
            "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"
        );
    }

    #[test]
    fn derives_bip49_nested_segwit_from_testnet_upub() {
        let x = xpub(BIP49_UPUB, Network::Testnet);
        assert_eq!(x.hinted, Some(ScriptType::P2shP2wpkh));
        assert_eq!(
            addr(&x, ScriptType::P2shP2wpkh, 0, 0, Network::Testnet),
            "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2"
        );
    }

    #[test]
    fn rejects_wrong_network_and_private_keys() {
        assert!(parse_input(BIP84_ZPUB, Network::Testnet).is_err());
        assert!(parse_input(BIP49_UPUB, Network::Bitcoin).is_err());
        // BIP-32 test vector 1 master private key.
        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
        let err = parse_input(xprv, Network::Bitcoin).unwrap_err().to_string();
        assert!(err.contains("PRIVATE"), "{err}");
        assert!(parse_input("not-an-address", Network::Bitcoin).is_err());
    }

    #[test]
    fn bare_addresses_expose_their_key_hash_when_they_can() {
        let x = xpub(BIP84_ZPUB, Network::Bitcoin);
        let secp = Secp256k1::verification_only();
        let n = Network::Bitcoin;
        let wpkh = derive_address(&secp, &x.xpub, ScriptType::P2wpkh, 0, 0, n).unwrap();
        let pkh = derive_address(&secp, &x.xpub, ScriptType::P2pkh, 0, 0, n).unwrap();
        let tr = derive_address(&secp, &x.xpub, ScriptType::P2tr, 0, 0, n).unwrap();

        // The same key yields the same id whichever address type carries it.
        assert_eq!(
            classify_address(&wpkh.address),
            (ScriptType::P2wpkh, Some(wpkh.key_id))
        );
        assert_eq!(
            classify_address(&pkh.address),
            (ScriptType::P2pkh, Some(wpkh.key_id))
        );
        assert_eq!(classify_address(&tr.address), (ScriptType::P2tr, None));
        assert_eq!(
            bitcoin::PubkeyHash::from_byte_array(wpkh.key_id),
            CompressedPublicKey(
                x.xpub
                    .derive_pub(&secp, &[ChildNumber::from(0), ChildNumber::from(0)])
                    .unwrap()
                    .public_key
            )
            .pubkey_hash()
        );
    }
}
