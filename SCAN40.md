# MSL Scan 40

Read-only explorer for the existing MSL chain. No genesis, supply, balance,
validator, fee, block or consensus changes. The historical fixture is the
signed state at height 140. A later unsigned state is never promoted.
91938236 is the planned numeric identifier for the pinned network. No EVM
registration or mainnet activation is implied. A different network returns
a null chain_id and must use its own pin, DB, host, cache and view directory.

## Run the archive

Use the core build environment from the repository (Go, Rust, RocksDB and
native libraries). Run from the repository root.

```sh
make msl explorer40
view=$(mktemp -d)
./msl scan-archive40 evidence "$view"
./msl-scan export "$view/index.json" "$view/scan.html"
./msl-scan "$view" 891403c3ba9438ab0b930019b60e2cc6fe152c1a2bba8d6839348611801d2ad5 127.0.0.1:9401
```

Open http://127.0.0.1:9401 or open scan.html offline. Search 10 for four
transactions, 68 for one, 140 for the tip. The HTML is a portable display
of a verified export, not a proof verifier. Rebuild from signed evidence
to verify independently. Keep generated files outside the source tree.

## Private indexer

1. Choose two independently administered non-signing observers with
   /v12/delta enabled, each with a dedicated config based on
   ops12/observer.json. Set Sources to one Region and Origin per config.
   Do not point either at a validator. Pin the expected network and
   validator hash out of band. Do not reuse the historical fixture on
   the wallet lab network.
2. For each observer bootstrap a separate private directory with
   `./msl mirror12 DIRECTORY CONFIG SIGNED_RECORD`, then supervise
   `./msl mirror12 DIRECTORY CONFIG` independently. Existing mirrors poll
   every 30 seconds and publish verified generations at checkpoint
   boundaries. The operator must verify source independence. Separate
   paths alone cannot prove it.
3. Copy ops40/watch.example.json to private storage. Set both mirror
   paths and RPC to the dedicated archive observer's HTTPS Comet origin
   with /block available from height 1. Restrict egress to that observer.
   Run `./msl scan-watch40 CONFIG NEW_VIEW_DIRECTORY`. Only this worker
   fetches missing blocks, sequentially with a timeout and no redirects.
   Polls start at two seconds and back off to 60 seconds. A lagging or
   unavailable source leaves the last view stale. A finalized conflict
   writes disputed and stops. Investigate both signed records, preserve
   the old files, and rebuild to a fresh directory from a trusted history.
   Never clear the marker as an automatic recovery step.
4. For PostgreSQL set SCAN40_PG only on the private writer before startup.
   Use a dedicated database, verified TLS and a restricted writer role
   owning only scan40. Precreate the schema from ops40/schema.sql where
   required. SQL changes and the checkpoint commit together, then the
   file replica is atomically replaced. A restart can retry an already
   committed checkpoint. Rebuild to a new directory when enabling SQL
   for a previously indexed installation. Never expose a DSN to a client.
5. Copy only index.json and status.json to the serving host over an
   authenticated one-way channel, preserving modification times, owner
   readability and atomic renames. Treat the publisher, files and host
   as trusted. Keep the API read-only. No RPC, PostgreSQL, signing keys,
   mirror directories or wallet secrets belong there. Retain encrypted
   backups of the trusted checkpoint and block archive offsite. Restore
   into a fresh database and directory, then compare height, hash, root
   and receipt counts before switching readers.

The signed header at H+1 authenticates state H and block H. The worker
checks founding identity, pinned validator set, signatures, state digest,
Comet block structure, transaction roots, height and parent links. Rust
checks exact liquid amounts and computes shard placement. Go decodes
native transactions. Confirmed requires a matching signed payment receipt.
Outside the rolling receipt window, older unverified execution outcomes
remain unknown. The index contains finalized blocks only. Provisional
forks are never exposed. Private validator and wallet metadata are excluded.

## Public host

Install msl-scan at /usr/local/bin, create a read-only msl-scan account,
provide NETWORK in /etc/msl-scan/network, and mount only the public view
at /var/lib/msl-scan/view. Install ops40/msl-scan@.service for instances
9401 and 9402. This Linux template denies outbound connect calls. Enforce
egress denial separately at the firewall. Use ops40/nginx.conf inside an
nginx http context. Put TLS and the WAF in front of loopback port 9400.
Configure real client IP handling exclusively for trusted proxy addresses.
Keep SSE unbuffered. Do not route misses, timeouts or unknown paths to RPC.
Health can be archive, synced, stale or disputed. A missing initial view
returns 503. Alert on disputes, stale checkpoints and sustained 429/5xx.

For MSL Pay route /v1/ on the matching lab host to a **lab-only** replica.
Do not route this prefix to a node or the payment handler. Wallet Explorer
and Activity → Check index use this prefix. The wallet checks network and
pin, rejects archives and never imports index results as proof. Home balance,
explicit proof retrieval, signing and settlement still use the wallet's
separate signed-proof/payment path. Rebuild wallet clients to ship changes.

## API

GET /v1/status, /v1/metrics, /v1/blocks, /v1/transactions, /v1/addresses,
/v1/validators, /v1/tokens/MSL and /v1/search?q=10. Append a height or
hash to blocks, an exact transaction hash or confirmed payment ID to
transactions, an address to addresses or a public validator ID to validators.
Use limit 1–100 and next_cursor as cursor. Cursors are offsets in a single
view. Restart pagination when indexed_height changes. /v1/events sends
block.finalized snapshots with height and health as the event ID. Reconnect
with Last-Event-ID and re-read the view on changes. Intermediate events
are coalesced. No transaction submissions or arbitrary RPC methods.

Amounts are strings in 10^-8 MSL units. TPS covers included transactions
in up to 100 completed block intervals. Proposed block counts are not
uptime or proof of misconduct. Unknown gas, contract, pricing, live head
lag and finality latency are not estimated. Log and token tables reserve
schema only. Contract execution, verified ABI, pending/replaced transactions,
external WAF, multi-region operation and uptime targets are not provided.
The full projection fits in RAM and is rewritten per checkpoint. Benchmark
memory and replace it with partitioned read replicas before large-scale use.

## Reproduce checks

```sh
go test -count=1 ./...
go vet ./...
SCAN40_TEST_INDEX="$view/index.json" go test -v -count=1 ./cmd/scan40
CHROME=/path/to/chrome node cmd/scan40/mobile.test.cjs http://127.0.0.1:9401/ "file://$view/scan.html"
CHROME=/path/to/chrome node wallet5/pay24.test.cjs
```

Run TestExplorer40 with SCAN40_PG only in an empty disposable test database.
It writes the fixture twice and verifies counts. TestMirrors40 uses two
local signed generations and a loopback archive, checks gaps from 131 to
140, rejects a conflicting parent and disconnects the observer. The
10,000-request handler test removes the replica file after loading, disables
the default HTTP transport and checks stale responses and misses. It is
neither a network throughput benchmark nor a production audit.
