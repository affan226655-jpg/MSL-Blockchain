# MSL operator upgrades 43, 44, 46 and 49

This is a partial rollout kit. No genesis, validator keys or voter weights change.
The historical fixture and the wallet site represent different networks. Never
install an archive pin in a live environment without independently checking it.

## 43 · Validator visibility and review

GET /v43/readiness on the private application reports vote counts, advisory
performance in basis points over the last 32–64 samples, declared owner
concentration, evidence flags, PoES recovery voter counts and pending case IDs.
Scores warm up again after restart or roster change. Owner commitments cannot
prove physical independence. Scores do not change consensus or impose penalties.
CometBFT retains proposer selection. Beacon42 remains the recovery committee draw.

Upgrade all replicas before proposing ReviewExtension43=true through the
[PoES policy procedure](POES37.md). Until activation the new action is denied.
For a pending case prepare a PoProposal containing only the current Sequence,
Epoch (membership version), and Appeal43 with CaseID and EvidenceHash (lowercase
64 hex). Keep the supporting material private. Use the existing
`msl poes-message proposal.json NETWORK` to obtain the signing bytes in hex.
Review and sign externally with the operator hybrid credentials, add Votes,
and submit as Item5.PoES through private governance. A full roster quorum
excluding the accused and banned operators may extend the existing 14-day
review by seven days once. The ban and hold persist. Penalty settlement still
runs automatically at expiry. There is no vote to erase proven double signing.

## 44 and 46 · Separate submission guard

Build the native msl application and edge41 as in [NODES41](NODES41.md).
Install msl at /opt/msl/msl. On a two-host sandbox keep consensus and private
P2P on A. Put independent observer processes, guard, gateway, indexer, proof
workers and Explorer readers on B under separate service users. Use independent
upstream sources and private authenticated tunnels. Both hosts remain single
points of failure. Two readers of one upstream cannot prove independence.

1. Populate ops49/mirrors.json under /etc/msl49 with the real network and
   validator pin, plus the [operator pin and endorsements](HYBRID42.md).
   Supply two separate read-only observer exports with atomic CURRENT.json
   and referenced generations. Give msl-guard and msl-backup read access
   only to these exports and endorsements. Keep node homes private.
2. Install msl-guard46.service and enable it on the gateway host. The guard
   verifies signed checkpoints locally every five seconds. It requires equal
   heights, roots and tips, nondecreasing height, optional hybrid quorum as
   configured by v42, and a header less than 90 seconds old with at most five
   seconds of future clock skew. Keep clocks synchronized. Preserve its state
   directory across restarts. After membership changes pause submissions,
   independently revalidate the new pins, archive the previous lease and
   establish a new trusted height before restarting.
3. Populate ops49/submit.json with the same network and validator pin plus
   real private upstreams. Install as /etc/msl41/submit.json and restart
   msl-edge@submit. GuardDir enables these checks. Existing v41 configs
   without that field keep legacy behavior. Route all public writes through
   this gateway. Block direct application access. Upstreams must now report
   the correct active.pin at /v11/network. Pin checks are health checks.
4. Only the guard can write its lease. The gateway needs read access only.
   A missing, closed or expired lease (15 seconds), mismatched pin, or PAUSE
   file in GuardDir returns 503 to new submissions. Create PAUSE manually
   to suspend and remove it after review. Existing requests can finish.
   Monitor msl_submit_guard_open and msl_ready_backends on private /metrics.
   Scan and proof routes remain separate. This never stops validator voting.

## 49 · Encrypted observer snapshots

Provision an independent random 32-byte binary key as /etc/msl49/mirror-key
with mode 0600 and a separate offline recovery copy. Install the backup service
and timer under systemd with user msl-backup. The timer attempts a backup every
15 minutes. Monitor failures and the last successful height. Record the printed
height and manifest ID in a trusted inventory outside the vault. Replicate the
vault to independent storage separately. No cloud account is configured.

```sh
msl backup49 MIRRORS_JSON VAULT KEY_FILE
msl restore49 MIRRORS_JSON VAULT KEY_FILE MANIFEST_ID EMPTY_OBSERVER_DIRECTORY
```

Use existing private directories. Backup accepts historical checkpoints and
does not imply liveness. Only matching signed observer state is archived.
AES-256-GCM uses random nonces. HKDF separates encryption and keyed object
names. Unchanged shards are reused. Metadata, endorsements and shard references
form an encrypted manifest. Equality and sizes may be observable. Keep all
referenced objects. Restore verifies every object, network, pin, signed state
and required hybrid endorsements before mirror publication. Confirm the
expected height and root against the external inventory before connecting
a restored mirror. Existing healthy mirrors reject equal and older heights.
Use a clean staging directory for disaster recovery. A restored observer
cannot sign blocks or recover validator keys, vote locks or full block history.

## Verification

Run go test -count=1 ./..., go vet ./... and bash ops41/smoke.sh with the
native dependencies installed. The signed height-140 fixture tests replay,
freshness, incremental reuse, wrong keys, damaged shards and restore. Live
activation, hardware signer rollout, post-quantum block votes, distributed
key generation, automated key rotation, multi-region drills and independent
review remain open.
