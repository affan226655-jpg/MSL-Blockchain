# Core 39 • Adaptive transaction and block capacity

This is an opt-in application protocol for the existing MSL chain. Installing the source does not start a node, issue coins, change the genesis or authorize a policy. Legacy records omit the new fields. The active network is identified by its full existing hash. The numeric domain is 91938236.

## Deployment and activation

1. Verify the latest signed state and independent validator pin with the [PoES preflight](POES37.md). Keep the current signing locks, journal, validator roster, encrypted snapshots and application database. Never restore an earlier ledger over a running validator.
2. Rebuild libengine.a with Rust, build all Go binaries including cmd/relay28, rebuild the light client using build-proof.sh and distribute compatible wallets before activation. Deploy the same rules to all voting and observing nodes. Older proof readers cannot verify the new active metadata. Rehearse on isolated copies first.
3. Run `msl profile39 config.toml candidate.toml` against a stock CometBFT config. Inspect the new file and stage it on stopped nodes. The command refuses to replace existing files. It sets a 2s commit timeout, enables recheck, disables skipping that timeout and sets the mempool byte and count ceilings. This is a tuning target. Actual block times also include consensus work. Ensure CometBFT consensus MaxBytes permits the selected data capacity plus header, commit and evidence overhead. The application cannot override a smaller engine allowance.
4. Use the existing signed, time-delayed PoES proposal with Policy.MaxKiB39 set to 2048. A conflicting pending fixed-fee motion must settle first. This field is covered by the same membership-version, network, sequence, notice and quorum rules as other PoES settings. The activation block uses old packing. Its resulting state enables the new rules from the next height. No unilateral environment switch. Subsequent signed policies must retain a ceiling of 2048, 4096, 8192 or 16384 KiB. Rehearse larger sizes across actual servers before approval. A downgrade to incompatible software after activation requires a coordinated protocol migration.
5. Read GET /v39/capacity on an application node for enabled, capacity, feeBaseUnits, hybridFees, last block statistics, local reservations and resource limits. This endpoint is informational. Verify wallet prices using the signed light proof.

## Block builder and consensus checks

* Start at 1024 KiB. Every 64 committed blocks, compare total transaction data bytes including protobuf framing with the window budget. Above 75% twice doubles capacity. Below 25% three times halves it. Equality resets the streak. Floor 256 KiB. The initial ceiling is 2048 KiB. Emergency burn pause or PoES level 4–5 stops increases. Ceiling changes apply on a window boundary.
* Respect the smaller of the engine proposal allowance and application limit. Hardware-independent limits are 8192 items, 32768 estimated verification work units and 16384 estimated write units. These are conservative protocol weights for submitted actions, not measured processor time or a cap on background scheduled jobs. One item costs 1 plus rounded-up KiB, with extra work for votes, complex actions and cross-shard operations. Work and write weights are specified in capacity39.go.
* The proposer prefers simple payments, then heartbeats and then other transactions. Preserve input order within each priority and skip duplicate, failed or over-budget entries. Priority is local and cannot make an otherwise valid block fail. Persistent congestion can delay low priority items.
* ProcessProposal runs the same finalization logic on a temporary state. FinalizeBlock enforces the limits again. Invalid transactions invalidate an active proposal and receive no ledger debit. Duplicate raw hashes and invalid nonce reuse are rejected. Independent transfers can use the existing 32-item parallel Go/Rust shard batches. Overlapping operations fall back to ordered application. CometBFT retains header, hash, evidence and commit verification. The application retains the common state commitment and shard certificate checks.
* The node tracks at most 50000 local reservations, 256 MiB of submitted payload bytes and 32 slots per sender. Actual process memory includes indexes, runtime and engine overhead. Simple signed payments can queue up to 16 nonces ahead. Future admission projects only the counter, never actual settlement. Recheck and the committed state govern execution. Reservations last at most 100 heights, clear on commit or stale base fee and are local to the node. Restart clears local tracking.

## Wire format and prices

JSON remains the wallet input for POST /v5/submit. The upgraded node collects certificates and emits compact binary only for exactly reversible simple P-256 transfers. Other actions use canonical Go Item5 JSON. Direct P5 payments below 25 MSL require a signed window. Legacy large notices retain their separate 30-block release rule. P2P actions, invoices and governance retain their own expiry or version checks.

The signing bytes are UTF-8 JSON of the ordered array below. Amounts and fees are decimal strings of base units. Heights, chain ID and nonce are integers.

```json
["MSL39",91938236,"NETWORK","FROM","TO","100000000",0,"100000",193,292,"100000"]
```

The last three fields are first height, last height (inclusive, at most 100 blocks total) and maximum fee. Direct-address wallet users may set a maximum before review. The wallet refuses higher quotes and signs an even tighter cap equal to the displayed price. Repricing requires a new signature. Outstanding legacy notices must be renewed after a price change. Scheduled transfers can stop and sponsored orders may need cancellation or expiry when the fee changes.

Binary fields in order are marker 89 4d 53 27 (hex), 65-byte sender public key, 32-byte destination payload, 64-byte signature and six unsigned big-endian 64-bit integers (amount, price, maximum, nonce, start and end). The sender is derived from the key. A certificate adds an eight-byte revision and pairs of one roster index and 64 signature bytes. Decode against the committed roster. Full approval verification remains mandatory. Plain data takes 213 bytes. Four shard signatures bring the fixture to 481 bytes versus 1246 bytes for the same JSON envelope. Larger committees require more bytes.

| Class | Encoded maximum |
|---|---:|
| Direct and QR | 4 KiB |
| Merchant or personal action | 8 KiB |
| Cross-shard | At least 16 KiB ceiling for the class |
| Co-signed or hybrid | 32 KiB |
| Candidate heartbeat | 64 KiB |
| Governance and certified roster change | 250 KiB |

Fee pressure is the larger of byte utilization and verification work utilization during the window. The next base fee in MSL is 0.0001 below 25%, 0.001 through 50%, 0.002 through 75%, 0.005 through 90% and 0.01 above 90%. Hybrid direct transactions advance one price band for their extra verification and one more above 6144 combined public-key and signature bytes, capped at 0.01. Ordinary payments share a base fee. Variable committee votes affect overall pressure without changing the price after signing. Existing fee distribution remains in use.

## Storage and recovery

The existing RocksDB atomic commit, bounded Zstandard snapshots, verified delta synchronization, light-client proofs, encrypted replica backups and guarded pruning remain in the commit path. Configure MSL_BACKUP_KEY and independent replica locations as described in the storage guide. No credentials or cloud targets are bundled. The application does not prune the CometBFT block store automatically.

For public CometBFT history from height one through a pinned signed record, use the following offline commands. Each output must be new.

```sh
msl blocks39 pack blocks.jsonl new.gz RECORD NETWORK PIN
msl blocks39 unpack new.gz restored.jsonl RECORD NETWORK PIN
```

The tool verifies the signed anchor, block linkage, height, chain and basic block structure, then publishes the complete output only on success. It normalizes line endings. Limits are 32 MiB per JSON line and 4 GiB per expanded file. These are public gzip records, separate from encrypted state backups. A larger chain will need segmented export. The historical archive index remains a bounded fixture viewer, not a general-purpose explorer.

## Local checks and remaining gates

Run go test -count=1 ./..., go vet ./..., Rust engine tests and CHROME=/path/to/chromium node wallet5/pay24.test.cjs. The wallet test signs a synthetic transaction locally, intercepts submission and independently verifies P-256. The sample archive of 140 historical blocks round-tripped from 456517 bytes to 124238 bytes compressed. Corrupt data was rejected.

MSL_STRESS=100000 go test -run '^TestSignedStress$' -count=1 -v . exercised the isolated classic signing and execution engine. One run took 12.950 seconds for 3125 batches, 7722.07 transactions/s. It excludes proposal construction, network, consensus, committee certificates and durable commits. No network throughput is established. Test sustained traffic, scheduled job load, admission fairness, larger committees, replay and failure recovery on independent hosts. Physical devices, multi-server timing, release signing, live governance and production deployment are pending.
