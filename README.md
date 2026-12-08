# Exposed BTC Tracker

Small CLI utility to track the amount and percentage of BTC you hold at addresses that have exposed their public keys

## Usage

```sh
cargo build --release

# One or more extended public keys and/or addresses
./target/release/btc-tracker zpub6rFR7y4Q2Aij... bc1q... 1A1zP1...

# Or keep them out of your shell history: one per line, "#" for comments
./target/release/btc-tracker --file wallet.txt
```

The report goes to stdout and progress messages to stderr, so `> report.txt` captures only the report.

| Option | Default | Meaning |
| --- | --- | --- |
| `-f, --file <PATH>` | | Read inputs from a file (`-` for stdin). Repeatable. |
| `-n, --network <NETWORK>` | `mainnet` | `mainnet`, `testnet`, `testnet4` or `signet`. |
| `--api-url <URL>` | blockstream.info | Base URL of any Esplora-compatible API. Also `BTC_TRACKER_API_URL`. |
| `--gap-limit <N>` | `20` | Stop scanning a key after this many consecutive unused addresses. |
| `--probe-depth <N>` | `5` | Receive addresses checked per script type when detecting how a plain `xpub` is used. |
| `--script-type <TYPE,...>` | detect | Scan extended keys as `legacy`, `nested-segwit`, `native-segwit` and/or `taproot`. |
| `--concurrency <N>` | `4` | Simultaneous API requests. |
| `-o, --output <MODE>` | `terminal` | `terminal` (report and charts) or `json`. |
| `--funded-only` | | Hide zero-balance addresses in the address table. |
| `-q, --quiet` | | No progress messages. |

## What counts as exposed

An address is reported as exposed when its public key can be read from the blockchain or mempool:

- **Spent from**: it has spent at least one output, confirmed or not. The spending input contains the public key (or, for script-hash addresses, the script and the keys in it).
- **Taproot**: it is a P2TR address that has received funds. The output itself contains the key.
- **Same key as another address**: it has never spent, but another scanned address controlled by the same key has. This is detected between addresses derived from the same extended key, and between P2PKH and P2WPKH addresses in a list.

A taproot spend is not treated as exposing other address types of the same key, because it reveals only the tweaked output key.

## How extended keys are scanned

- Keys are expected at account level (for example `m/84'/0'/0'`), as exported by most wallets. Addresses are derived at `0/i` (receive) and `1/i` (change).
- `ypub`/`zpub` (and `upub`/`vpub`) are scanned as the script type their prefix names.
- A plain `xpub`/`tpub` does not name a script type. The first `--probe-depth` receive addresses of each of the four types are checked, and only types with history are scanned in full. Use `--script-type` to skip detection.
- Only used addresses derived from an extended key are reported. Listed addresses are always reported.

## Privacy

Every address is sent to the API server, which can then link them to each other and to your IP address. To avoid that, run your own Esplora-compatible server (for example [electrs](https://github.com/Blockstream/electrs) or [mempool](https://github.com/mempool/mempool)) and pass `--api-url`.

Never give this tool an extended private key (`xprv...`). It refuses them.

## Limitations

- Pay-to-public-key (P2PK) outputs have no address and are not looked up, so a key exposed only through an old P2PK output is not detected.
- Multisig extended keys (`Ypub`, `Zpub`) and output descriptors are not supported.
- A plain `xpub` whose first use of a script type lies beyond `--probe-depth` is missed for that type.
- Public API servers rate-limit. Requests are retried with backoff; a large wallet may scan faster with a lower `--concurrency` or your own server.

## Development

```sh
cargo test
```

Tests run offline. Each output mode is a renderer over the same `Report` structure (`src/render/`), so a new mode such as HTML is a new `OutputMode` variant and module.
