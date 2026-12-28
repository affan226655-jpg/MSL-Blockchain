# MSL 4.0 • Execution and consensus

Use a fresh test network. Build with Go 1.24, rustc 1.85, GNU Make, GCC and the OpenSSL development library. Read README.md for wallet setup, NETWORK.md for mesh mode and GOVERNANCE.md for candidate admission. The network remains experimental.

## Execution

A signed batch contains at most 32 disjoint transfers. Go verifies the signatures and schedules one job per touched shard. Rust prepares the debit and credit independently on their account owners. Publication waits for all jobs, so a rejected credit, insufficient funds, invalid signature, nonce error or overflow cancels the entire batch. Fees are counted only on success. The tests deliberately overflow a receiver in another shard and verify that the other transfer and the sender nonce are unaffected.

The 256 account buckets form one replicated state. Their low prefix bits assign them to 1, 2, 4 or 8 execution shards. The lab starts with two. A batch with at least four transfers per current shard doubles the count, capped at eight. Four consecutive light batches with at most one transfer per shard halve it. Splitting changes bucket ownership for the next batch. Each node still stores all accounts and uses one network finality certificate. There are no independent shard chains or separate shard committees.

Updated buckets use copy-on-write. Go hashes the changed bucket contents in canonical key order. Rust calls OpenSSL SHA-256 on the affected ancestor paths. The root includes fees, burned supply, layout and registry digest. A full rebuild is used when recovering a snapshot and as a test reference. The public account map is still copied per proposed block.

## Storage and synchronization

At multiples of 64, verify the state root, network, next-committee beacon, membership history and prepare and commit votes. The node atomically replaces checkpoint.json and reads it back before deleting block bodies and vote journals through checkpoint height minus 64. It retains at least 64 recent block bodies on a node with continuous local history. A new node bootstrapped from a checkpoint may have fewer. Historical receipt generation requires a retained block. Keep any needed receipts separately.

A node at least 64 blocks behind a stored checkpoint can accept its certified state and replay the remaining blocks. This trusts the eligible voting quorum and the original network definition. It skips historical execution and does not prove that every earlier transition was replayed. The snapshot limit is 16 MiB. Beyond it the writer retains history and fast synchronization is limited to the last successful snapshot. A compacted peer cannot furnish individual pruned block bodies. Monitor disk growth and keep complete backups including vote locks. Do not roll back active signing state.

## Threshold draw

At bootstrap a trusted provisioning process generates a 4-of-6 BLS12-381 sharing using drand Kyber. Public commitments are in genesis and a private beacon.key is in each node directory. The bootstrap host sees those shares. Separate the six bundles and protect the provisioning host. Six DKG roles run within one process. Commitment votes still require Ed25519 plus ML-DSA-65. BLS is used only to generate the next draw and is not post-quantum.

The initial committee is derived from genesis. After a prepare certificate and persisted lock, a validator releases a share for that exact block header with its commit vote. The verified threshold result becomes part of the finalized tip, so different sets of four valid shares yield the same subsequent draw. The draw is intended to remain unknown before sufficient shares are released, assuming a trusted bootstrap host and fewer than four compromised shares. After publication, the committee and timeout rotations are visible. There is no claim of complete unpredictability, permanent availability or immunity to attacks.

## Reproduce the measurements

Run the following from the extracted directory.

    make test
    make stress
    MSL_STRESS=1000000 go test -timeout 60m -count=1 -run '^TestSignedStress$' -v .
    MSL_STRESS=10000000 go test -timeout 90m -count=1 -run '^TestSignedStress$' -v .

The Rust tests in make stress run real balance and nonce transitions over 64 synthetic accounts with up to eight worker threads, a 32-transfer batch limit, a cross-shard publication barrier and dynamic resizing. They check value conservation in every batch and aggregate nonces and fees at completion. Signing, Merkle hashing, persistence, network traffic and consensus are excluded.

The separate signed test generates fresh signatures and increasing nonces, verifies Ed25519, applies transfers and fees and compares incremental roots against full reconstruction periodically. It uses synthetic balances and excludes quorum votes, disk writes and P2P replication. The ten-million signed run was interrupted by workspace restart. The ten-million execution-only run completed. See RESULTS.txt. Throughput depends on host contention and is not network TPS.
