# Mythical System Labs · MSL Pay 36 sandbox

[P0–P3 risk remediation and release gates](RISK-REMEDIATION-P0-P3.md)

[Automatic payment confirmation and merchant webhooks](AUTOMATIC-PAYMENTS.md)

[MSL Payment API v1 · separate Go/PostgreSQL testnet payment service and architecture](PAYMENT-API-DESIGN.md)

[MSLVM • Solidity sandbox, Studio and verified mirror RPC](MSLVM.md)

[Operator upgrades 43, 44, 46 and 49 • Review, payment guard and encrypted recovery](OPS49.md)

[Core 42 • PoES recovery and hybrid checkpoint checks](HYBRID42.md)

[Core 41 • Dedicated nodes and failover](NODES41.md) · [Standalone Explorer](https://github.com/affan226655-jpg/MSL-Explorer)

[MSL Scan • Signed archive and indexer](SCAN40.md)

[Core 39 • Adaptive transaction and block capacity](CAPACITY39.md)

[Core 38 • Validator protection and private committee rehearsal](SECURITY38.md)

[Core 37 • PoES v3 sandbox rules and release gates](POES37.md)

[MSL Pay 36 wallet and merchant guide](PAY36.md) · Test coins only.

[MSL Pay 28 testnet guide](TESTNET28.md) · [Explorer and faucet](https://msl-pay-testnet-28.resilientdot128.chatgpt.site) · Sandbox funds only.

[MSL Pay 24 Android and extension](wallet5/README.md) offers QR payments, a v23 merchant checkout screen and verified read-only wallet and network views. Test coins only.

[Merchant payments 23.0](BUSINESS23.md) adds an optional watch-only observer, unique receiving addresses, direct settlement accounting, refund approvals, test token adapters and recovery drills. Existing consensus and network pins stay unchanged.

[Person-to-person payments 22.0–22.9](P2P22.md) adds direct transfers, MSL IDs, escrow, scheduled transfers and delayed wallet recovery. This is a coordinated software upgrade. The original signers remain offline.

[21.1 upgrade and recovery guide](STABILITY211.md) covers lossless payment proofs, readiness checks, rolling order history and persistent webhook retries.

[Payment protocol 15, gateway 16 and security controls 21](PAY15.md) build on the v14 node. Payment actions are restricted to the private testnet starting with 3ce99676. This source update has not started the validators. The older network IDs and signed archives below are historical fixtures.

[Release 14](SECURITY14.md) isolates HTTP client limits and adds persistent peer holds, a local dashboard and optional shared budgets. Read the gateway migration instructions before enabling the new mutual TLS configuration.

[Release 13](UPGRADE13.md) adds encrypted observer recovery, a searchable offline explorer, optional proposal packing, wallet checks and developer tooling. The original network is offline.

[Operator tools and verification results](OPERATIONS12.md) cover signed replicas, endpoint routing, hybrid approvals, recovery and the local EVM preview. The v11 consensus format remains unchanged.

The primary implementation is this repository's main branch. The 11.1 node adds continuity tooling and keeps the v11 consensus, wallet and database formats. Existing network operators should use the stopped-home flow below. Older test labs are separate experiments. Do not combine balances across networks or run a new genesis to upgrade a node.

## Network identity

MSL designates **91938236** (`0x57addbc`) for its planned Mainnet. See [project metadata](networks/msl-mainnet.json). This is a project designation only. There is no external EIP-155 registration, active Mainnet, or EVM RPC in this release.

The existing unified testnet retains its 64-character network ID and CometBFT chain ID. Its numeric ID is unset. Continue verifying the full network ID and validator pin in the wallet. The planned number cannot authorize a connection or sign a transfer.

After rebuilding, run `./msl network-info NODE_HOME` or query `GET /v11/network` on the local wallet API. The response separates `active` from `plannedMainnet`. Recheck for collisions before any future EVM integration.

## Build from this repository

This source distribution follows the v11.1.0 sandbox release at upstream commit `90aa587fa99c89eab85446d851301a37dff6a3c5`. It preserves the network ID and consensus code. The repository has its own publication history. Executables, compiled wallet proof WASM and private node directories are excluded. Use only disposable test assets.

On Linux amd64 use Go 1.26.12, Rust 1.85.1, GCC, Make, OpenSSL development files, RocksDB 9.10 and gflags static archives, and development libraries for Snappy, zlib, bzip2, LZ4, Zstandard and xxHash. Node 24 is used for the wallet tests.

    git clone https://github.com/affan226655-jpg/MSL-Blockchain.git
    cd MSL-Blockchain
    sha256sum -c --quiet SHA256SUMS
    make
    (cd cluster && go build -trimpath -o ../msl10 .)
    bash build-proof.sh
    bash testnet/rebuild-comet.sh
    go test -run TestExistingLedger111 -v .

For the wallet checks, run `npm ci` in `wallet5`. For the local lab read [README11.md](README11.md). Run the checksum check on a clean checkout before regenerating files. Private validator state must be maintained separately. Cloning the repository does not grant signing rights.

## Historical v14 results on the retired testnet

The existing private unified network resumed at height 131. The new binary continued it through height 163 using the original nine homes. All nine stopped with the same app hash. All five original transfers remain in the same order. The eight validator balances increased with scheduled test rewards. The four recipient balances and every account nonce stayed the same at the signed height 140 comparison. This is a single-host sandbox. Previous temporary wallet test keys were ephemeral. Having the history does not restore spending access.

The included read-only records contain test addresses and public ledger data. The package excludes node homes, wallet private keys, backup secrets and validator signing state. It cannot operate the original validators by itself. Never clone active signer data. The latest local report at 163 has no following signed header included. The signed history in this release extends through 140.

## Check the retired network evidence offline

After building the node, run from this repository with the libraries described in STORAGE.md. The hashes below identify this sandbox. For real operators the expected network ID and validator pin must come from independently trusted records. The included checksums are not independent certification.

    sha256sum -c --quiet SHA256SUMS
    NET=891403c3ba9438ab0b930019b60e2cc6fe152c1a2bba8d6839348611801d2ad5
    PIN=d647a1dc1bfada262ea54faba80644360cb99138c68ec06fc7d57f3293b579f4
    ./msl verify11 evidence/block131.json "$NET" "$PIN"
    ./msl verify11 evidence/block140.json "$NET" "$PIN"

With build dependencies, run make libengine.a and go test -run TestExistingLedger111 -v . to check 140 linked blocks against the signed chain, compare all five transfers and verify account continuity. This is a historical check, not a freshness proof. For a validator-set transition the header's true signing set must match the pinned set and the record. Otherwise verification stops.

## Upgrade an existing nine-node lab

Use the same dedicated data directory outside the source tree. Stop all processes cleanly and preserve a protected offline backup including Comet data and vote locks. Use the original network ID, backup settings and latest trusted signing state. Do not roll back locks. Keep the stopped manifest independently protected. It contains hashes of sensitive configuration and is not part of the distributed release.

    bash testnet/upgrade11.sh anchor "$LAB" "$NET" "$NEW_PRIVATE_MANIFEST"
    bash testnet/upgrade11.sh resume "$LAB" "$NET" "$NEW_PRIVATE_MANIFEST"

Create the anchor before a compatible binary change using a known-good installation. During the first 11.0 to 11.1 cutover, compare all original storage9 heights and roots with the inspected state as well. Once blocks advance the old manifest becomes stale. After stopping, audit the current state before recording the new anchor. A mismatch requires review. Never overwrite a trusted manifest to bypass a mismatch. The wrapper checks each home and compares ledger, genesis, config, signer and vote-lock fingerprints before starting. It cannot detect a complete rollback of both data and its reference. This launcher is specific to the eight local file signers and one observer. Keep the same ports. For a disposable new development chain only, see README11.md.

Keep changes on main compatible with the existing network. Any consensus or storage change requires an explicit migration and activation plan.

[Native MSL gas, sponsor plans and token Studio](TOKENS58.md)
