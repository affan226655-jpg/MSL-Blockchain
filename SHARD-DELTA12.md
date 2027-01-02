# Signed incremental observer shard archives

An optional offline observer command extends the existing `replicate-shards12`
and `verify-replicas12` commands. It does not run a validator or modify the
existing chain, genesis, balances, consensus or signing rules.

Obtain a signed `update12` JSON response from the authorized checkpoint
export endpoint (`POST /v12/delta`, operator enables `MSL12_EXPORT=yes`)
for the **independently trusted** exact base height/root. Download it into a
private file (regular file, permission 0600), not a validator home. The
exporter may return a full signed checkpoint if the base has been pruned.
The same validator set must be independently pinned in both configs. Do not
take the trusted base or validator pin from an untrusted peer or manifest.

```sh
umask 077
./msl replicate-delta12 OLD_MANIFEST OLD_CONFIG OLD_HEIGHT OLD_ROOT SIGNED_UPDATE TARGET_CONFIG NEW_MANIFEST
./msl verify-replicas12 NEW_MANIFEST TARGET_CONFIG TRUSTED_TARGET_HEIGHT TRUSTED_TARGET_ROOT NEW_SIGNED_RECORD
```

The configs use the existing Network, Pin and Roots fields; OLD_CONFIG
describes the old manifest layout and TARGET_CONFIG describes the target
layout (both may be the same file if unchanged). Each lane needs at least
two explicitly provisioned private roots; use independent hosts or mounted
storage for meaningful redundancy. The command itself cannot prove distinct
physical devices or failure domains. Configs, update and old manifest are
private regular files with a 128 MiB read bound each.

- Reconstruct and authenticate the old manifest at the independently pinned
  exact height/root. One intact replica per old lane is sufficient; a lane
  with no intact replica fails.
- Verify a strictly newer checkpoint against its signed CometBFT commit,
  original network, pinned validator set and complete reconstructed state
  root. Require the canonical delta or full-checkpoint encoding emitted by
  the exporter. A changed roster requires separate trusted pin handling;
  this command intentionally refuses automatic trust rotation.
- Reuse existing verified content-addressed partition files without rewriting
  them. Missing target copies are written and synced from the authenticated
  state. Conflicting or unreadable target copies are never overwritten and
  publication is denied. The prior manifest is never modified. A new
  immutable manifest is linked atomically only after all target copies are
  checked and the complete new state is reconstructed and verified again.
- An interrupted operation can leave unreferenced partition files, which
  can be reused on retry. Do not delete a partition referenced by any retained
  manifest. Retain external trusted heights/roots; local files alone cannot
  prevent rollback or select the newest known checkpoint. A shared storage
  outage can still prevent publication.

This is incremental portable **observer storage**, not independent shard
consensus or independently finalized transactions. It reconstructs the full
state in memory and is not evidence of distributed execution throughput or
production WAN resilience. Real remote mounts and multi-host failover must
be tested by their operators.

Fixture tests use the real signed block 131 and 140 records. A separate
disposable signed checkpoint fixture verifies unchanged partition inode and
mtime reuse. Tests cover one missing replica per lane, missing all copies
of one lane, repeat/retry, corrupt target copy, wrong base height/root,
wrong target signature, noncanonical delta, tampered target root, rollback,
full checkpoint fallback, and authenticated reconstruction.
