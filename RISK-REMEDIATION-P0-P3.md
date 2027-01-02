# MSL risk remediation P0–P3

This is a source/test upgrade of the existing MSL Chain and sandbox wallet
architecture. Do not create another production chain, reset genesis,
restore stale signing state, or activate mainnet. The previous audit
reviewed main 08dbaeb2fd2be42b543191d795c4efd9fefa79ff.

## P0 payment correctness

- Backend and client require a chain-signed adaptive Window39 for API
  payments/refunds. New invoices cannot open on a legacy network without
  activated capacity/deadline rules; the source does not activate those
  rules on an existing network. Payment window begins after invoice
  issuance, covers the next possible block, never extends beyond invoice
  expiry, and respects the existing inclusive 100-block maximum.
  A signed proof already at the expiry height cannot authorize a new
  transfer. Direct legacy wallet transfers remain available separately
  as observation-only, not automatically authorized server fulfillment.
- Server checkout QR/link now emits the same payer-bound mslapi648 format
  as the API wallet. Exact terms, network, payer and server endpoint
  trust are checked. Old msl24 remains a distinct direct-payment route.
- Optional historical receipt recovery reads only a private loopback
  Comet RPC. It cryptographically verifies the pinned equal-power
  validator commit at block H and H+1, the transaction inclusion Merkle
  proof, and the next signed header's committed execution-result Merkle
  proof (success code and exact canonical native transfer ID). A raw
  transaction, RPC status or balance movement is never confirmation.
  Historical evidence uses the same trusted validator set and cannot
  bridge a validator rotation without verified historical anchors.
  Persistent per-reservation cursors survive pruned recent history and
  service restart. Reserved late receipts are quarantined for manual
  resolution, never automatically Paid. The archive itself is optional;
  when unavailable, reservations remain unresolved, not falsely failed
  or automatically retried. It is not a full archival index or a claim
  that an absent payment is provably failed. Authenticated invoice
  participants can read recovered cryptographic evidence. Existing
  mobile wallet recent-state proof verifier does not independently
  verify this historical format, so it cannot claim independently
  verified Paid from an archived server status alone.

## P1 consensus and recovery

- See SHARD-FAILOVER11.md: explicitly governed full-roster preparation
  fallback, strict whole-roster quorum AND at least original affected
  committee votes numerically, separate domain/epoch/policy sequence.
  Existing default encoding, signatures, state and consensus remain
  unchanged. Do not enable without coordinated signed governance.
  This is not independent shard finality or a promise of WAN failover.
- See PIN-ROTATION-RECOVERY.md: offline verification of independently
  reviewed old/new anchors, continuous quorum-signed headers and committed
  validator transition; read-only parity check of source and distinct
  restored PostgreSQL backups, including archive records and all tables.
  Optional proof41 private persistent floor rejects restart rollback
  and root conflict. No tool silently changes a live wallet, database
  identity, validator set or pin. Coordinated operator activation and
  actual original node custody remain required.

## P2/P3 verification and release

See RELEASE-READINESS-P2P3.md for reproducible bounded Rust/Go tests,
PoES model sensitivity, local mirror/restore evidence and independent
release requirements. Kernel transfers are not network TPS or real
signed blocks. Same-host tests do not prove geographical independence.
External audit, real independent validators, HSM/operator custody,
multi-region partition/load drills and verified original host recovery
remain production gates. No public service, real-funds acceptance,
mainnet activation or production signing is authorized by these tests.

## Recorded verification (January 2–3, 2027 UTC/IST)

- Deadline and uniform QR regression tests passed. The existing signed
  governance activated adaptive capacity and the new governed preparation
  policy using only eight freshly generated disposable test validators.
  Before activation, API invoice creation failed closed. With actual
  PostgreSQL and signed chain proofs, native payment and refund passed
  automatically, including retry/idempotency and offline recovery.
- Real CometBFT RPC returned a verified block and execution-result Merkle
  proof for the actual committed payment. A test-only filter simulated
  a pruned recent receipt after a genuine fresh account proof. The
  durable archive worker recovered the exact payment and exported its
  compact evidence. Separate PostgreSQL durability tests proved
  restart/recovery, proof tampering rejection and legacy late-receipt
  quarantine. No actual mainnet or published testnet was touched.
- Merged root suite: 119 passed, 7 skipped, no failure. Signed transition
  verifier: 13 passed; proof41: 4 passed; DB preflight unit passed and
  separately exercised a real PostgreSQL 17 dump/restore with 18 tables.
  The optional full-roster fallback also passed the six-live-of-eight
  and refusal-at-five peer tests, historic ledger continuity, and
  production binary build in the isolated source workspace.
- 4,096 signed differential/loopback transfers, 2,560 invalid-batch
  rejection checks, 580 PoES sensitivity scenarios, Rust suite 14/14,
  plus synthetic 100k, 1M and 10M kernel transfer conservation checks
  passed. See P2/P3 release checklist for limitations. Do not quote
  kernel throughput as network TPS.
