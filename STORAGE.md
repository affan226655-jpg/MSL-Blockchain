# MSL 9.0 · Local validator storage

The v8.1 protocol and account proof format remain unchanged. This upgrade applies to chain state. Consensus blocks, signatures, voting locks, wallet keys and the separate sandbox receipt database have their own formats. The sandbox still uses bbolt. Use only disposable test networks.

## Start a fresh network

The included binary targets Debian 13 x86-64. RocksDB 9.10 and gflags 2.2 are linked statically. Install OpenSSL 3, libstdc++6, liblz4-1, libsnappy1v5, libbz2-1.0, zlib1g, libzstd1 and libxxhash0. Check dynamic dependencies with ldd msl. Run the following from the extracted folder with a new private directory and a public test wallet address. The wallet is in wallet5/web.

    chmod +x msl testnet/cometbft testnet/*.sh
    umask 077
    mkdir -m700 example-backups
    openssl rand 32 >example-backups/archive.key
    export MSL_BACKUP_KEY="$PWD/example-backups/archive.key"
    export MSL_LAB_REPLICA_ROOT="$PWD/example-backups/copies"
    bash testnet/demo.sh local-nine YOUR_P5_ADDRESS

This lab creates one separate replica directory per node on this host. This exercises the mechanism but does not protect against loss of the host. Preserve the backup key independently and never regenerate it over an existing key. On restart use the same environment and bash testnet/local.sh local-nine. Inspect the local service with curl -fsS http://127.0.0.1:31003/v9/storage. stateJsonBytes and stateZstdBytes measure one head payload, excluding the mirror, indexes, WAL, metadata and filesystem overhead.

## Existing v8.1 lab

First stop the old node, its Comet process and its signer cleanly. Keep an independent offline backup of the complete private home and the latest vote lock. Never run two signing instances. Record the old current-pin output including height and application hash. Start with one stopped observer.

    ./msl migrate9 HOME
    ./msl current-pin HOME
    ./msl storage9 HOME

Compare the height and root independently with the old node and the following block header. Then use v9 binaries and the same consensus configuration. Start the application with ./msl chain HOME BASE_PORT and start Comet as described in QUICKSTART.md. Chain startup also performs the migration automatically if state9.rocks and STORAGE9 are both absent. The v8.1 file state6.db is opened read-only, validated against its stored root and supply, and copied to a private staging directory. A read-back check precedes directory rename. Once the marker exists, a missing RocksDB is an error. Do not delete the marker or reuse the legacy database after new blocks. It stays at the migration height. No v7 or mainnet conversion is provided.

## Data and recovery

The Rust engine owns RocksDB handles. Each finalized block writes two level-3 Zstandard state frames, commitment, height and size metadata in one synchronous write batch with WAL. The decoder bounds the uncompressed frame below 128 MiB and checks its SHA-256 digest. Startup validates network, height, committed root, membership and supply. A valid mirror repairs a failed primary record. Both are in one database and cannot replace independent backups. A full state outside the size bound halts persistence. Current state is still serialized in full. No throughput improvement or total disk savings are guaranteed.

Every 64 heights the same atomic batch includes an indexed state checkpoint. With MSL_BACKUP_KEY set, the node additionally writes level-9 Zstandard archives encrypted with the existing AES-GCM archive scheme, locally and at every configured absolute directory in MSL_REPLICAS, colon separated. Use dedicated directories per validator on independent storage. Use filesystems supporting atomic hard links and directory fsync. Monitor slow storage as archive writes and verification are synchronous. The existing msl6 filename prefix is intentional. Legacy gzip archives remain readable. New archives require v9.

## Automatic pruning

Every 64 heights, after archiving, up to four oldest eligible RocksDB checkpoints are examined in order. Default MSL_KEEP_SECONDS is 7776000, or 90 days of consensus time. At least two recent checkpoint intervals are protected. The age threshold can be changed on startup. Zero is intended only for a disposable test. Eligibility also requires the backup key, a local archive and at least one distinct replica. Every configured copy must open, authenticate, decompress and match the checkpoint. The node refuses aliases of the same file. It cannot prove that two different files occupy different devices or countries.

If verification fails, pruning stops at that checkpoint. Missing backups can cause disk growth. Configure backup storage before running the node, check audit.ndjson and monitor free space. The checkpoint deletion and prunedThrough marker are atomic. RocksDB reclaims the obsolete bytes during compaction, which can lag behind logical deletion. Archive files themselves remain intact. This does not delete Comet blocks, evidence, latest state, private keys, vote locks or the old migration file. Total data growth is not capped.

With the node stopped, set the same per-node backup variables. Use these commands to inspect or recover missing archive copies. The application hash for height H is in the authenticated header at H+1.

    ./msl verify9 HOME HEIGHT
    ./msl archive9 HOME HEIGHT TRUSTED_APP_HASH
    ./msl prune9 HOME
    ./msl storage9 HOME

archive9 writes missing copies only. Quarantine a corrupt file for investigation before backfilling it. Use selected.appHash for the requested height when reading verify9 output. The top-level appHash refers to the current head. To restore an application snapshot into a new observer with verified founding.json, use ./msl restore6 NEW_HOME ARCHIVE TRUSTED_APP_HASH. Comet history and configuration must also be consistent before networking. Never recover validator signing state from an application snapshot.

## Rebuild and verify

Use Go 1.26.12, Rust 1.85.1, GCC, GNU Make, libssl-dev, librocksdb-dev 9.10, libgflags-dev, libsnappy-dev, liblz4-dev, libbz2-dev, zlib1g-dev, libzstd-dev and libxxhash-dev. Run make clean followed by make test. ROCKS_LIB defaults to /usr/lib/x86_64-linux-gnu. The static archives must be installed there or in the selected ROCKS_LIB path. See notices for library licensing.

For the live storage exercise, install curl, jq and OpenSSL and run bash testnet/storage-check.sh NEW_PRIVATE_PATH. To check migration as well, supply an extracted v8.1 package directory as a second argument. This loopback test uses disposable keys, accelerated blocks, zero retention and two local paths. It compares the old and new heads, verifies pruning of checkpoint 64, checks checkpoint 192, restores a separate observer against block 65 and tests restart. No real 90-day or multi-host run is implied.
