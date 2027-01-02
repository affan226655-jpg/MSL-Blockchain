# MSL security and resilience update: risk areas 2–7

Scope: source upgrade on the existing unified network; no genesis, network ID,
numeric chain ID 91938236, coin supply, balances, previous history or signing
state was changed. Governed protocol changes remain disabled on existing
chains until proper quorum authorization and coordinated deployment. No mainnet
or public testnet deployment is represented by these results.

| Risk | Implemented and verified here | Still needed before production |
|---|---|---|
| 2. Shard availability | Governed minimum-four prepare committees; deterministic lane merging/splitting; 4-member local HTTP committee with one offline accepted three signatures, two offline refused; previous strict full-roster fallback retained. | Activate only via governance after operator rehearsal; independent shard finality/distributed execution not implemented. |
| 3. Recovery | Independently anchored signed chain snapshot and separate encrypted last-sign-state verification, new observer restore, corruption/rollback rejection; disposable four-member cryptographic test and real CLI. | Latest authorized live checkpoint plus signer custody and independent storage, fencing and recovery drill. No production signing keys restored. |
| 4. Rotation | Signed contiguous old-to-new roster verification, strict JSON entry point and MSL Pay 65.0 Go/WASM proof verification; wallet requires existing trusted floor and fresh proofs from configured endpoints, rejects rollback, invalidates API session. | Payment API live DB migration remains intentionally fail-closed (historic archive pin lineage needed). Real roster activation, independent anchors and multi-operator rehearsal pending. |
| 5. Economic security | Conservative PoES reserve and ownership advisory; correlated groups and economic shocks; signed checkpoint local fail-closed operator gate, 13 targeted tests incl. earlier 580 sensitivity scenarios. No mandatory stake/mining introduced. | Independent operator identity, reserve custody, pricing/enforcement evidence and economics review. |
| 6. Performance | Exact-root incremental Merkle leaf/branch reuse while full-state digest stays canonical; gzip signed checkpoint delta; separate per-shard observer replica archive with hash/whole signed-root recovery. | Incremental full-state serialization, independently finalizing shard execution, real separate hosts, WAN latency, 10M signed end-to-end consensus load. |
| 7. Network | Bounded process admission (separate streaming lane, fixed-memory global budgets, socket caps) and offline HSM/sentry/multi-region topology preflight. | Actual network edge protection, independent regions/providers, HSM, external review and recovery drill. |

## Reproducible QA

Combined selected Go suites: 158 top-level PASS, 13 SKIP (optional dedicated
PostgreSQL, lab/benchmark and device fixtures not provisioned in this pass).
Includes old signed evidence continuity, recovery, committee policy,
compression, independent replica archive recovery and pinrotation tests.

Local signed execution stress, same native Go/Rust batch execution engine:
- 100,000 signed transfers, 3,125 batches, 78,108 cross-shard, 15.404 s.
- 1,000,000 signed transfers, 31,250 batches, 906,235 cross-shard, 158.874 s.
- Both checked conservation, nonce and fee burn and cold root parity.
- Previous 10,000,000 synthetic *unsigned Rust kernel* test is not a signed
  distributed or end-to-end TPS test. 10M real signed consensus test remains open.
- Signed checkpoint compressed from 7,423 to 3,228 bytes in a local fixture;
  signed remote-origin fallback exercised with simulated delay.
- No geographically independent hosts, hardware HSM, internet-scale inbound
  load, real wallet funds or production backup accesses were tested.

Read COMMITTEE-RESILIENCE11.md, RECOVERY65.md, PIN-ROTATION-RECOVERY.md,
POES37.md, INCREMENTAL-STATE-PERFORMANCE.md, and NETWORK-DEFENSE-PREFLIGHT.md.
