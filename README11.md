# Mythical System Labs • MSL 11.0 unified sandbox

Use a fresh private network and disposable keys. This release rebuilds the Go node with the Rust execution and RocksDB engine. Start with the commands below. The previous demo scripts still select older protocols. An existing v10 deployment is two independent economies. There is no balance import, bridge, token sale or banking connection.

## Local nine-node test

Use Linux x86-64, Debian 13 runtime libraries in STORAGE.md, Node 24, Bash, OpenSSL, jq and curl. Run from a private extraction with free loopback ports 31000–31083. Do not set unrelated MSL environment variables. The test creates disposable secrets in the printed private temporary directory. Do not share that directory.

    sha256sum -c --quiet SHA256SUMS
    node testnet/check11.cjs

The test provisions eight validators and one observer. It submits signed payments through the observer, checks committee requirements, split and merge, epoch rotation, signed account proofs and the supply equation across nine nodes. It then stops the lab and compares a recovered database with the app hash in the next block. Allow several minutes.

## Connect the wallet

Load wallet5/web as an unpacked extension, create a new disposable account and substitute its public p5 address. Never use a seed phrase or a real payment account.

    umask 077
    bash testnet/demo11.sh lab-eleven YOUR_P5_ADDRESS

Use the network ID and pin printed by the launcher. Set the first wallet endpoint to http://127.0.0.1:31083 and the second to http://127.0.0.1:31003 on the same host. Send a small test amount to a second wallet and check finality. A queued response does not prove settlement. Stop with Ctrl+C. Restart only the same stopped homes with the same storage environment.

    bash testnet/local11.sh lab-eleven
    curl -fsS http://127.0.0.1:31083/v11/shards | jq
    curl -fsS http://127.0.0.1:31083/v8/economy | jq

## What changed

- Each new founder generated with MSL11_UNIFIED=yes signs a dedicated Ed25519 duty public key into its registration. The roster must consistently include distinct duty keys. The signed founding charter commits to the roster. Keep duty11.key private. On separated private hosts follow QUICKSTART.md for the ceremony, enable this setting for every new founder and set MSL11_PEERS on each wallet ingress to a comma-separated list of the validators' private HTTPS origins. Keep the prepare route behind an authenticated private gateway. Loopback HTTP is for single-host labs. host10.sh remains available for enrolled hosts. The lab script handles these settings locally.
- All validators agree on one ledger, supply cap and partition plan. Eight decimal places give a cap of 100000000000000000 base units. Each address belongs to one shard by the low bits of the first decoded address byte. The shard balance sums must match liquid balances. Liquid balances plus all reserve funds plus cumulative burn must equal the cap.
- A wallet submits its existing signed transfer to /v5/submit. The ingress requests approvals at /v11/prepare. A committee member validates the proposed transaction against its local state. The sender and recipient committees must each supply more than two thirds of their members. A same-shard payment uses one quorum. Approvals bind the network, membership version, layout revision, count and full request. They are prechecks, not locks. Comet orders conflicting transactions and validators recheck authorization, balances and nonces before applying both writes in the same Rust-backed state transition. A failed execution publishes neither side. The batch path also checks certificates. Retry with fresh state after a layout change. Verify finality before resubmitting.
- The committed layout starts with two shards. A rolling eight-block count of at least twice the current shard count doubles it where at least two validators per resulting shard remain. The maximum is eight. Twelve inactive blocks halve the count down to two. Membership changes can force an earlier merge. Assignment is deterministic and rotates at each 64-block boundary, layout update and membership revision. With two members both signatures are required. Losing one can stall affected payments even when blocks still progress.
- All nodes still validate and store the complete chain. Committees are distributed approval groups within one BFT network. They do not have separate finality, randomized selection or isolated state storage. An operator can approve competing proposals, but only valid ordered transitions can settle. There is no production-scale throughput claim. The old msl10 route command is for the separate v10 experiment only.

## Incremental recovery

Keep the encrypted source archive, backup key, founding certificate and independently authenticated checkpoint hashes under separate controls. STORAGE.md describes the v9 archive mechanism. The delta contains ledger information and is compressed but unencrypted. Use a private channel. Stop the source node or use a consistent offline copy containing both retained checkpoints. Do not restore a validator signing directory from a snapshot.

    ./msl delta11 SOURCE_HOME 64 128 new-delta.gz
    mkdir -m700 fresh
    cp SOURCE_HOME/founding.json fresh/
    MSL_BACKUP_KEY=/private/key ./msl restore6 fresh ARCHIVE_64 TRUSTED_ROOT_64
    ./msl sync11 fresh new-delta.gz TRUSTED_ROOT_128
    ./msl storage9 fresh

Supply lowercase application hashes for heights 64 and 128 from authenticated headers at heights 65 and 129. Independent verification is the operator's responsibility. The test uses its own local Comet headers. The patch includes changed accounts, limits, deletions, any changed roster and full target metadata including recent history. It requires an exact base and a strictly later target. It checks supply, membership and the target root before a synchronous RocksDB commit and readback. This is an offline recovery and transfer workflow. It does not install the Comet block database, transfer signers or let an online node skip Comet replay.

## Build

Use the toolchain and native dependencies in QUICKSTART.md and STORAGE.md. Run make clean, make, go test -count=1 . and go vet ./... from this directory. The v10 auxiliary tool has its own module in cluster. See RESULTS11.txt for the current run and README10.md for legacy lab behavior.
