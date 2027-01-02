# Incremental state commitments and observer synchronization

This is a compatible optimization, not an independent shard-finality protocol.
No new genesis, network ID, balance rules, validator signatures, snapshot schema,
proof format, or application hash domain are introduced.

## Exact-root incremental account tree

FinalizeBlock reconstructs the complete authoritative account rows (including
limits, profile bytes and bounded history). The previous in-memory tree is
used only for buckets whose current rows compare exactly equal, including
nil versus empty representations. Only changed leaves and their ancestors
are hashed again. A cold process can reconstruct the same root from scratch.
The cache is bounded to one tree and never persisted; failed/repeated proposal
attempts cannot affect the output because fresh authoritative rows are compared
each time. RocksDB independently recomputes the canonical commitment before
its atomic write. In particular, the metadata continues to contain the hash
of the full canonical snapshot: this is not yet incremental full-state
serialization nor a new commitment algorithm.

## Observer replica synchronization

Existing signed checkpoint and delta endpoints still work. The producer sorts
removed account/limit identifiers for deterministic delta encoding and supports
gzip if explicitly negotiated. The client bounds the decompressed body,
independently checks the pinned signed target root, rejects rollback and atomically
publishes all shard partitions. Legacy callers get uncompressed JSON. A failed
closest origin does not prevent trying a second authorized replica.

The on-disk mirror remains a whole-state verified generation, not an independently
finalizing shard or proof that replicas occupy different machines. Keep geographically
separated observer storage, test loss of a region and independently authenticate
each restored checkpoint before deployment.

## Verification / release gates

```sh
go test -count=1 -v -run 'TestIncremental|TestCompressedIncrementalMirror|TestMirror12' .
MSL_STRESS=100000 go test -count=1 -v -run '^TestSignedStress$' .
MSL_STRESS=1000000 go test -count=1 -v -run '^TestSignedStress$' .
MSL_STRESS=10000000 go test -count=1 -v -run '^TestSignedStress$' .
```

Signed stress uses generated disposable wallets and the local Go/Rust
execution engine, checks balance, burn, nonces and periodic cold roots. It is
not an end-to-end consensus/WAN TPS result. The compressed mirror test uses
signed historical fixtures and two loopback origins with simulated delay;
this is not a real WAN benchmark. Real multi-host long-duration consensus,
storage I/O, partition recovery, independent shard finality, hardware signer
and operational gates must remain unclaimed until actually verified.

## Optional independent observer shard archives

A signed public observer checkpoint can be archived into separate pre-provisioned
mounts without modifying any validator home. The config is an operator-owned
JSON object: `Network`, `Pin`, and `Roots` (one array per current shard;
each array contains two to eight distinct, absolute, existing private directories).
Root directories must not be symlinks. Their location and independence must
be verified by the operator; separate directory names are not proof of separate
disks, machines or regions.

```sh
msl replicate-shards12 SIGNED_RECORD CONFIG NEW_MANIFEST
msl verify-replicas12 MANIFEST CONFIG EXPECTED_HEIGHT EXPECTED_ROOT NEW_SIGNED_RECORD
```

The exporter requires all configured replicas to write or read back and hash
correctly before publishing a new manifest. Unchanged partition content is
reused by its content hash; a mismatched existing object fails closed.
Restoration accepts any correct replica per shard, verifies partition assignment
and reconstructs the complete signed snapshot at the independently provided
height and root. Missing or corrupt replicas cannot silently become a lower
height or partial ledger. No validator signing state is read, restored or
activated by these commands. The signed record can be fed to the separate
observer recovery workflow. This is observer archive partitioning, not distributed
consensus execution, automatic remote storage provisioning, or independent shard
finality. Treat outputs as public ledger records, not encrypted validator backups.
