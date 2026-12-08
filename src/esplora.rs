//! Minimal client for the Esplora HTTP API (mempool.space, blockstream.info,
//! or a self-hosted instance).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use bitcoin::Network;
use reqwest::StatusCode;
use serde::Deserialize;

/// Per-address output counters as returned by `GET /address/:address`.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct TxoStats {
    pub funded_txo_count: u64,
    pub funded_txo_sum: u64,
    pub spent_txo_count: u64,
    pub spent_txo_sum: u64,
    pub tx_count: u64,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct AddressStats {
    pub chain_stats: TxoStats,
    pub mempool_stats: TxoStats,
}

impl AddressStats {
    /// True if the address appears in any transaction, confirmed or not.
    pub fn is_used(&self) -> bool {
        self.tx_count() > 0
    }

    pub fn tx_count(&self) -> u64 {
        self.chain_stats.tx_count + self.mempool_stats.tx_count
    }

    pub fn funded_count(&self) -> u64 {
        self.chain_stats.funded_txo_count + self.mempool_stats.funded_txo_count
    }

    /// Number of outputs spent from this address. Any spend, even one still
    /// in the mempool, has broadcast the spending public key.
    pub fn spent_count(&self) -> u64 {
        self.chain_stats.spent_txo_count + self.mempool_stats.spent_txo_count
    }

    /// Balance in satoshis, including unconfirmed transactions.
    pub fn balance_sat(&self) -> u64 {
        let funded = self.chain_stats.funded_txo_sum + self.mempool_stats.funded_txo_sum;
        let spent = self.chain_stats.spent_txo_sum + self.mempool_stats.spent_txo_sum;
        funded.saturating_sub(spent)
    }

    pub fn has_unconfirmed(&self) -> bool {
        self.mempool_stats.tx_count > 0
    }
}

/// Where address history comes from. A trait so the scanner can be tested
/// offline, and so other backends (Electrum, bitcoind) could be added.
#[allow(async_fn_in_trait)]
pub trait ChainSource {
    async fn address_stats(&self, address: &str) -> Result<AddressStats>;
}

/// Public Esplora instance used when `--api-url` is not given.
///
/// blockstream.info tolerates short bursts of lookups noticeably better than
/// mempool.space, which it otherwise matches; it has no testnet4 instance.
pub fn default_api_url(network: Network) -> Result<&'static str> {
    Ok(match network {
        Network::Bitcoin => "https://blockstream.info/api",
        Network::Testnet => "https://blockstream.info/testnet/api",
        Network::Signet => "https://blockstream.info/signet/api",
        Network::Testnet4 => "https://mempool.space/testnet4/api",
        other => bail!("no default API for {other}; pass --api-url"),
    })
}

pub struct EsploraClient {
    http: reqwest::Client,
    base_url: String,
    retries: AtomicU64,
}

const MAX_ATTEMPTS: u32 = 6;

impl EsploraClient {
    pub fn new(base_url: &str) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("btc-tracker/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(15))
            .build()
            .context("failed to build HTTP client")?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            retries: AtomicU64::new(0),
        })
    }

    /// How many requests had to be repeated (rate limiting, server errors).
    pub fn retries(&self) -> u64 {
        self.retries.load(Ordering::Relaxed)
    }

    /// One request, classified as success, retryable failure or fatal failure.
    async fn try_once(&self, url: &str) -> Result<AddressStats, Attempt> {
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| Attempt::Retry(anyhow!(e.without_url())))?;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            return Err(Attempt::Retry(anyhow!("server returned {status}")));
        }
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(Attempt::Fatal(anyhow!(
                "server returned {status}: {}",
                sanitize(&body)
            )));
        }
        response.json::<AddressStats>().await.map_err(|e| {
            Attempt::Fatal(anyhow!(e.without_url()).context("unexpected response format"))
        })
    }
}

/// Makes server-supplied text safe to print: no control characters (which
/// could carry terminal escape sequences) and a bounded length.
fn sanitize(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

/// Parses an API base URL, returning it alongside a form that is safe to
/// print: no username, password, query string or fragment.
pub fn parse_api_url(raw: &str) -> Result<(String, String)> {
    // The parse error is deliberately not chained to the input, which may
    // contain credentials.
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| anyhow!("invalid --api-url: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("invalid --api-url: scheme must be http or https");
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("invalid --api-url: no host"))?;
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let display = format!(
        "{}://{host}{port}{}",
        url.scheme(),
        url.path().trim_end_matches('/')
    );
    Ok((raw.trim().to_string(), display))
}

enum Attempt {
    Retry(anyhow::Error),
    Fatal(anyhow::Error),
}

impl ChainSource for EsploraClient {
    async fn address_stats(&self, address: &str) -> Result<AddressStats> {
        let url = format!("{}/address/{address}", self.base_url);
        let mut delay = Duration::from_millis(500);
        for attempt in 1.. {
            match self.try_once(&url).await {
                Ok(stats) => return Ok(stats),
                Err(Attempt::Fatal(e)) => {
                    return Err(e.context(format!("lookup of {address} failed")))
                }
                Err(Attempt::Retry(e)) if attempt >= MAX_ATTEMPTS => {
                    return Err(e.context(format!(
                        "lookup of {address} failed after {MAX_ATTEMPTS} attempts"
                    )))
                }
                // Public instances rate-limit; back off and try again.
                Err(Attempt::Retry(e)) => {
                    self.retries.fetch_add(1, Ordering::Relaxed);
                    if std::env::var_os("BTC_TRACKER_DEBUG").is_some() {
                        eprintln!("retrying {address} in {delay:?}: {e:#}");
                    }
                    tokio::time::sleep(delay).await;
                    delay *= 2;
                }
            }
        }
        unreachable!("loop returns on success or final failure")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_esplora_response_and_derives_balance() {
        let json = r#"{"address":"bc1q...","chain_stats":{"funded_txo_count":3,
            "funded_txo_sum":5000,"spent_txo_count":1,"spent_txo_sum":1500,"tx_count":4},
            "mempool_stats":{"funded_txo_count":1,"funded_txo_sum":200,
            "spent_txo_count":0,"spent_txo_sum":0,"tx_count":1}}"#;
        let stats: AddressStats = serde_json::from_str(json).unwrap();
        assert!(stats.is_used());
        assert_eq!(stats.tx_count(), 5);
        assert_eq!(stats.spent_count(), 1);
        assert_eq!(stats.balance_sat(), 3700);
        assert!(stats.has_unconfirmed());
        assert!(!AddressStats::default().is_used());
    }

    #[test]
    fn server_text_is_stripped_of_escapes_and_truncated() {
        assert_eq!(
            sanitize("  \x1b[31mbad\x07\r\n address \n"),
            "[31mbad address"
        );
        assert_eq!(sanitize(&"x".repeat(5000)).len(), 200);
    }

    #[test]
    fn api_url_display_hides_credentials() {
        let (raw, shown) =
            parse_api_url("https://user:hunter2@node.example:3000/api/?token=abc#frag").unwrap();
        assert!(raw.contains("hunter2"));
        assert_eq!(shown, "https://node.example:3000/api");
        let err = parse_api_url("ftp://user:hunter2@host/")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(parse_api_url("not a url").is_err());
    }
}
