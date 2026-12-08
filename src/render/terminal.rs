//! Plain-text report with Unicode bar charts.

use std::fmt::Write;

use comfy_table::{presets, Cell, CellAlignment, Color, Table};

use super::{format_btc, RenderOptions};
use crate::analysis::{percent, Exposure, ExposureKind, Report};

const BAR_WIDTH: usize = 48;
// Exposed and safe use different glyphs as well as colours, so the charts
// still read correctly without colour (pipes, NO_COLOR, colour blindness).
const EXPOSED_GLYPH: &str = "█";
const SAFE_GLYPH: &str = "░";

#[derive(Clone, Copy)]
struct Style {
    color: bool,
}

impl Style {
    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }
    fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }
    fn red(self, text: &str) -> String {
        self.paint("31", text)
    }
    fn green(self, text: &str) -> String {
        self.paint("32", text)
    }

    /// A bar `width` cells long whose first `exposed` cells are marked exposed.
    fn bar(self, exposed: usize, width: usize) -> String {
        let exposed = exposed.min(width);
        format!(
            "{}{}",
            self.red(&EXPOSED_GLYPH.repeat(exposed)),
            self.green(&SAFE_GLYPH.repeat(width - exposed))
        )
    }
}

/// Scales `value` out of `max` to a number of bar cells, never rounding a
/// non-zero value down to an invisible bar.
fn cells(value: u64, max: u64, width: usize) -> usize {
    if value == 0 || max == 0 {
        return 0;
    }
    let scaled = (value as f64 / max as f64 * width as f64).round() as usize;
    scaled.clamp(1, width)
}

pub fn render(report: &Report, options: &RenderOptions) -> String {
    let style = Style {
        color: options.color,
    };
    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = write_report(&mut out, report, options, style);
    out
}

fn write_report(
    out: &mut String,
    report: &Report,
    options: &RenderOptions,
    style: Style,
) -> std::fmt::Result {
    let s = &report.summary;
    let title = format!("Exposed BTC report ({})", report.network);
    writeln!(out, "{}", style.bold(&title))?;
    writeln!(out, "{}", "═".repeat(title.chars().count()))?;

    section(out, style, "Summary")?;
    writeln!(out, "  Total balance      {} BTC", format_btc(s.total_sat))?;
    writeln!(
        out,
        "  Exposed            {}",
        style.red(&format!(
            "{} BTC  ({:.2}%)",
            format_btc(s.exposed_sat),
            s.exposed_pct
        ))
    )?;
    writeln!(
        out,
        "  Not exposed        {}",
        style.green(&format!(
            "{} BTC  ({:.2}%)",
            format_btc(s.safe_sat),
            percent(s.safe_sat, s.total_sat)
        ))
    )?;
    writeln!(
        out,
        "  Addresses          {} checked, {} used, {} holding funds",
        s.addresses_checked, s.addresses_used, s.addresses_funded
    )?;
    writeln!(
        out,
        "  Exposed addresses  {} ({} holding funds)",
        s.addresses_exposed, s.addresses_exposed_funded
    )?;

    if s.total_sat > 0 {
        section(out, style, "Share of balance with an exposed public key")?;
        let exposed = cells(s.exposed_sat, s.total_sat, BAR_WIDTH);
        // Keep a sliver of "safe" visible unless everything really is exposed.
        let exposed = if s.safe_sat > 0 {
            exposed.min(BAR_WIDTH - 1)
        } else {
            exposed
        };
        writeln!(
            out,
            "  {}  {:.2}% exposed",
            style.bar(exposed, BAR_WIDTH),
            s.exposed_pct
        )?;
        writeln!(
            out,
            "  {} exposed   {} not exposed",
            style.red(EXPOSED_GLYPH),
            style.green(SAFE_GLYPH)
        )?;

        section(out, style, "Balance by address type")?;
        let max = report
            .by_script_type
            .values()
            .map(|b| b.total_sat)
            .max()
            .unwrap_or(0);
        for (script_type, bucket) in &report.by_script_type {
            let width = cells(bucket.total_sat, max, BAR_WIDTH);
            let exposed = cells(bucket.exposed_sat, max, BAR_WIDTH);
            writeln!(
                out,
                "  {:<12} {}{}  {} BTC, {:.1}% exposed",
                script_type.label(),
                style.bar(exposed, width),
                " ".repeat(BAR_WIDTH - width),
                format_btc(bucket.total_sat),
                percent(bucket.exposed_sat, bucket.total_sat)
            )?;
        }

        section(out, style, "Balance by exposure status")?;
        let max = report
            .by_exposure
            .values()
            .map(|b| b.total_sat)
            .max()
            .unwrap_or(0);
        for (kind, bucket) in &report.by_exposure {
            let width = cells(bucket.total_sat, max, BAR_WIDTH);
            let exposed = if *kind == ExposureKind::Safe {
                0
            } else {
                width
            };
            writeln!(
                out,
                "  {:<30} {}{}  {} BTC, {:.1}% of total, {} address(es)",
                kind.label(),
                style.bar(exposed, width),
                " ".repeat(BAR_WIDTH - width),
                format_btc(bucket.total_sat),
                percent(bucket.total_sat, s.total_sat),
                bucket.addresses
            )?;
        }
    }

    let shown: Vec<_> = report
        .addresses
        .iter()
        .filter(|a| !options.funded_only || a.balance_sat > 0)
        .collect();
    section(out, style, "Addresses")?;
    if shown.is_empty() {
        writeln!(out, "  (none)")?;
    } else {
        let mut table = Table::new();
        table.load_preset(presets::UTF8_BORDERS_ONLY);
        if !options.color {
            table.force_no_tty();
        } else {
            table.enforce_styling();
        }
        table.set_header([
            "Address",
            "Type",
            "Path",
            "Txs",
            "Balance (BTC)",
            "Public key",
        ]);
        for a in &shown {
            let (status, color) = match &a.exposure {
                Exposure::Safe if a.tx_count == 0 => ("unused".to_string(), Color::DarkGrey),
                Exposure::Safe => ("not exposed".to_string(), Color::Green),
                Exposure::Spent => ("EXPOSED (spent from)".to_string(), Color::Red),
                Exposure::Taproot => ("EXPOSED (taproot)".to_string(), Color::Red),
                Exposure::SharedKey { via } => (format!("EXPOSED (same key as {via})"), Color::Red),
            };
            table.add_row(vec![
                Cell::new(&a.address),
                Cell::new(a.script_type.label()),
                Cell::new(a.path.as_deref().unwrap_or("-")),
                Cell::new(a.tx_count).set_alignment(CellAlignment::Right),
                Cell::new(format_btc(a.balance_sat)).set_alignment(CellAlignment::Right),
                Cell::new(status).fg(color),
            ]);
        }
        for line in table.to_string().lines() {
            writeln!(out, "  {line}")?;
        }
    }
    let hidden = report.addresses.len() - shown.len();
    if hidden > 0 {
        writeln!(
            out,
            "  {}",
            style.dim(&format!("{hidden} zero-balance address(es) hidden"))
        )?;
    }

    if !report.notes.is_empty() {
        section(out, style, "Notes")?;
        for note in &report.notes {
            writeln!(out, "  - {note}")?;
        }
    }
    Ok(())
}

fn section(out: &mut String, style: Style, title: &str) -> std::fmt::Result {
    writeln!(out, "\n{}", style.bold(title))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::build_report;
    use crate::esplora::{AddressStats, TxoStats};
    use crate::scan::{Origin, ScanResult, ScannedAddress};
    use crate::wallet::ScriptType;

    fn scanned(name: &str, t: ScriptType, funded: u64, spent: u64) -> ScannedAddress {
        ScannedAddress {
            address: name.to_string(),
            script_type: t,
            origin: Origin::Listed,
            key_id: None,
            stats: AddressStats {
                chain_stats: TxoStats {
                    funded_txo_count: 1,
                    funded_txo_sum: funded,
                    spent_txo_count: u64::from(spent > 0),
                    spent_txo_sum: spent,
                    tx_count: 2,
                },
                ..Default::default()
            },
        }
    }

    fn sample() -> Report {
        build_report(
            "bitcoin",
            ScanResult {
                addresses: vec![
                    scanned("bc1q-safe", ScriptType::P2wpkh, 75_000_000, 0),
                    scanned("bc1q-spent", ScriptType::P2wpkh, 30_000_000, 5_000_000),
                    scanned("1-emptied", ScriptType::P2pkh, 1_000, 1_000),
                ],
                notes: vec!["a note".to_string()],
                lookups: 3,
            },
        )
    }

    #[test]
    fn bar_cells_scale_and_stay_visible() {
        assert_eq!(cells(0, 100, 40), 0);
        assert_eq!(cells(100, 100, 40), 40);
        assert_eq!(cells(50, 100, 40), 20);
        assert_eq!(cells(1, 1_000_000, 40), 1);
        assert_eq!(cells(5, 0, 40), 0);
    }

    #[test]
    fn plain_output_has_figures_and_no_escape_codes() {
        let options = RenderOptions {
            color: false,
            funded_only: false,
        };
        let text = render(&sample(), &options);
        assert!(!text.contains('\x1b'), "{text}");
        assert!(text.contains("Total balance      1.00000000 BTC"), "{text}");
        assert!(text.contains("0.25000000 BTC  (25.00%)"), "{text}");
        assert!(text.contains("25.00% exposed"), "{text}");
        assert!(text.contains("EXPOSED (spent from)"), "{text}");
        assert!(text.contains("1-emptied"), "{text}");
        assert!(text.contains("- a note"), "{text}");
        // A quarter of the 48-cell headline bar is exposed.
        let bar = format!("{}{}", "█".repeat(12), "░".repeat(36));
        assert!(text.contains(&bar), "{text}");
    }

    #[test]
    fn funded_only_hides_empty_addresses_and_color_adds_escapes() {
        let options = RenderOptions {
            color: true,
            funded_only: true,
        };
        let text = render(&sample(), &options);
        assert!(text.contains("\x1b[31m"));
        assert!(!text.contains("1-emptied"));
        assert!(text.contains("1 zero-balance address(es) hidden"));
    }
}
