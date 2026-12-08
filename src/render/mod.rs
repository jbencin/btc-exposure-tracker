//! Report renderers. Each output mode turns a [`Report`] into a string;
//! adding a mode (e.g. HTML) means a new variant here and a new submodule.

mod terminal;

use anyhow::Result;

use crate::analysis::Report;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputMode {
    /// Human-readable report with charts, for the terminal
    Terminal,
    /// The full report as JSON, for scripts
    Json,
}

pub struct RenderOptions {
    /// Use ANSI colours (terminal mode only).
    pub color: bool,
    /// Leave zero-balance addresses out of the address table.
    pub funded_only: bool,
}

pub fn render(report: &Report, mode: OutputMode, options: &RenderOptions) -> Result<String> {
    Ok(match mode {
        OutputMode::Terminal => terminal::render(report, options),
        OutputMode::Json => {
            let mut json = serde_json::to_string_pretty(report)?;
            json.push('\n');
            json
        }
    })
}

/// Formats satoshis as a BTC amount with all eight decimal places.
pub fn format_btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_btc_without_floating_point() {
        assert_eq!(format_btc(0), "0.00000000");
        assert_eq!(format_btc(1), "0.00000001");
        assert_eq!(format_btc(123_456_789), "1.23456789");
        assert_eq!(format_btc(2_100_000_000_000_000), "21000000.00000000");
    }
}
