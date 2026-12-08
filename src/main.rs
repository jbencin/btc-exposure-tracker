//! btc-tracker: report how much BTC sits at addresses with exposed public keys.

mod analysis;
mod esplora;
mod render;
mod scan;
mod wallet;

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use bitcoin::Network;
use clap::{Parser, ValueEnum};

use crate::esplora::EsploraClient;
use crate::render::{OutputMode, RenderOptions};
use crate::scan::{ScanConfig, Scanner};
use crate::wallet::{Input, ScriptType};

/// Report how much of your BTC sits at addresses whose public keys are exposed.
///
/// A public key is exposed once an address has been spent from, or immediately
/// for address types that put the key on-chain (taproot).
#[derive(Parser, Debug)]
#[command(version, about)]
struct Cli {
    /// Extended public keys (xpub/ypub/zpub, account level) and/or addresses
    #[arg(value_name = "XPUB_OR_ADDRESS")]
    inputs: Vec<String>,

    /// Read more inputs from a file, one per line ("-" for stdin, "#" comments)
    #[arg(short, long, value_name = "PATH")]
    file: Vec<PathBuf>,

    /// Bitcoin network the inputs belong to
    #[arg(short, long, value_enum, default_value = "mainnet")]
    network: NetworkArg,

    /// Esplora API base URL [default: blockstream.info for the chosen network]
    #[arg(long, value_name = "URL", env = "BTC_TRACKER_API_URL")]
    api_url: Option<String>,

    /// Consecutive unused addresses after which scanning a key stops
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=1000))]
    gap_limit: u32,

    /// Receive addresses checked per script type when detecting how a plain
    /// xpub is used
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u32).range(1..=1000))]
    probe_depth: u32,

    /// Scan extended keys as these script types instead of detecting them
    #[arg(long, value_enum, value_delimiter = ',', value_name = "TYPE")]
    script_type: Vec<ScriptType>,

    /// Maximum simultaneous API requests
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=32))]
    concurrency: u8,

    /// Report format
    #[arg(
        short,
        long,
        value_enum,
        default_value = "terminal",
        value_name = "MODE"
    )]
    output: OutputMode,

    /// Leave zero-balance addresses out of the address table
    #[arg(long)]
    funded_only: bool,

    /// Do not print progress messages
    #[arg(short, long)]
    quiet: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum NetworkArg {
    Mainnet,
    Testnet,
    Testnet4,
    Signet,
}

impl From<NetworkArg> for Network {
    fn from(arg: NetworkArg) -> Self {
        match arg {
            NetworkArg::Mainnet => Network::Bitcoin,
            NetworkArg::Testnet => Network::Testnet,
            NetworkArg::Testnet4 => Network::Testnet4,
            NetworkArg::Signet => Network::Signet,
        }
    }
}

/// Collects raw input tokens from the command line and any `--file` sources.
fn collect_tokens(cli: &Cli) -> Result<Vec<String>> {
    let mut tokens = cli.inputs.clone();
    for path in &cli.file {
        let text = if path.as_os_str() == "-" {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .context("failed to read stdin")?;
            text
        } else {
            std::fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?
        };
        tokens.extend(parse_token_file(&text));
    }
    Ok(tokens)
}

/// One or more whitespace/comma separated tokens per line; `#` starts a comment.
fn parse_token_file(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or(""))
        .flat_map(|line| line.split(|c: char| c.is_whitespace() || c == ','))
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect()
}

async fn run(cli: Cli) -> Result<()> {
    let network: Network = cli.network.into();
    let tokens = collect_tokens(&cli)?;
    if tokens.is_empty() {
        bail!("no inputs given: pass extended public keys or addresses, or use --file");
    }
    let inputs = tokens
        .iter()
        .map(|token| {
            // Never echo a whole token back: it may be a mistyped private key.
            let shown: String = token.chars().take(12).collect();
            wallet::parse_input(token, network).with_context(|| format!("input \"{shown}...\""))
        })
        .collect::<Result<Vec<Input>>>()?;

    let (api_url, api_url_shown) = match &cli.api_url {
        Some(url) => esplora::parse_api_url(url)?,
        None => esplora::parse_api_url(esplora::default_api_url(network)?)?,
    };
    if !cli.quiet {
        eprintln!("Querying {api_url_shown}");
    }
    let client = EsploraClient::new(&api_url)?;
    let scanner = Scanner::new(
        &client,
        ScanConfig {
            network,
            gap_limit: cli.gap_limit,
            probe_depth: cli.probe_depth,
            concurrency: cli.concurrency.into(),
            forced_types: cli.script_type.clone(),
            quiet: cli.quiet,
        },
    );
    let scan = scanner.scan(&inputs).await?;
    if !cli.quiet && client.retries() > 0 {
        eprintln!(
            "{} request(s) were retried (rate limiting or server errors); \
             a lower --concurrency may be faster",
            client.retries()
        );
    }
    let report = analysis::build_report(&network.to_string(), scan);

    let stdout = std::io::stdout();
    let options = RenderOptions {
        color: stdout.is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        funded_only: cli.funded_only,
    };
    let rendered = render::render(&report, cli.output, &options)?;
    if !cli.quiet && cli.output == OutputMode::Terminal {
        eprintln!();
    }
    stdout.lock().write_all(rendered.as_bytes())?;
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(error) = run(Cli::parse()).await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn token_files_allow_comments_and_separators() {
        let text = "# my wallet\nzpub123  # main\n\nbc1qaaa, bc1qbbb\n  1abc\n";
        assert_eq!(
            parse_token_file(text),
            vec!["zpub123", "bc1qaaa", "bc1qbbb", "1abc"]
        );
    }

    #[test]
    fn script_types_parse_by_name_and_alias() {
        let cli = Cli::parse_from(["btc-tracker", "x", "--script-type", "legacy,p2tr"]);
        assert_eq!(cli.script_type, vec![ScriptType::P2pkh, ScriptType::P2tr]);
        assert!(Cli::try_parse_from(["btc-tracker", "x", "--script-type", "p2sh"]).is_err());
    }
}
