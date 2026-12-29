# MSL Core 37 • Proof of Earned Security v3

**Opt-in consensus application upgrade for sandbox rehearsal. No live activation.** The v3 proposal takes precedence over conflicting earlier schedules. This integrates with the existing App5 application, CometBFT and RocksDB. No genesis operation, account migration, new validator secrets, wallet update or token issue occurs on installation. A nil PoES field is omitted from old records. Nodes that lack these rules must be upgraded before any proposal is submitted or they can disagree on the app hash.

## Coverage of the 12 proposals

| Area | Implemented or retained | Open work before release |
|---|---|---|
| 1. Earned reserve | Locked service rewards, minimum for new voters, double floor for high risk, modeled loss and risk gates | Calibrate exposure and common ownership, verify independent evidence of service. Incumbent seats remain during bootstrap even below floor. |
| 2. Rolling rewards | Rust integer locks and releases, daily lots, versioned policy, finite existing pool and supply audit | Approve budget, thresholds and tier rules. No automatic promotion. |
| 3. Collusion | Local grouping of matching signal commitments for human review | Independent telemetry, correlation analysis, false positive testing |
| 4. Sybil controls | Existing candidate authentication, committee review, owner and validator key checks, 90 days of observation and reserve before admission | Independent proof that different commitments represent different owners |
| 5. Selection | Existing full equal-power set and proposer rotation | Unpredictable selection and private committees remain research |
| 6. Signer | Existing remote signing and persistent vote locks | Provision hardware, validate fencing, threshold signing and disaster recovery |
| 7. Evidence | CometBFT duplicate-vote events, case deduplication, hold, exclusion from rewards and delayed treasury penalty | Independent review and appeal machinery, additional objective evidence types and production evidence retention |
| 8. Exit | Epoch boundary, original authorization and 180-day hold plus lot maturity and open cases | Long-running churn and transition tests |
| 9. Safety | Existing strict quorum and signed changes, five application risk levels | Partition exercises and independent safety review. No automatic quorum reduction. |
| 10. Checkpoints | Pinned signed archive verification and read-only manifest | Recent independent anchors, validator transition proofs across trust periods and restored node test |
| 11. Shards | Existing shard preparation certificates with common settlement | Independent shard commits remain disabled pending atomicity proof and recovery tests |
| 12. Governance | Domain-bound admin quorum, sequence, membership version, activation delay, manifest and code commitments | Independent operator veto, binary attestation, cancellation procedure and audited rollout |

## Rehearsal

Build with the repository toolchain and rebuild libengine.a. Run the Go and Rust suites before any rehearsal.

```sh
go test -count=1 ./...
go vet ./...
rustc --edition=2021 --test engine.rs -o /tmp/msl-engine-tests
/tmp/msl-engine-tests
NET=891403c3ba9438ab0b930019b60e2cc6fe152c1a2bba8d6839348611801d2ad5
PIN=d647a1dc1bfada262ea54faba80644360cb99138c68ec06fc7d57f3293b579f4
./msl poes-preflight evidence/block140.json "$NET" "$PIN"
```

These are historical fixture identifiers. Independently obtain the correct anchors for deployment. The signed archive at 140 has 12 accounts and five payments. The stopped state at 163 lacks the required signed header. Neither is proof of current state. Never roll back to 140 to fill this gap. Preserve the original database, signing locks and latest commit. Do not mix the separate MSL Pay testnet with this archive. 91938236 is a planned numeric identifier in the signature domain, not proof of public registration.

Read GET /v37/poes on an upgraded node for status, cases, operators, lots, policy, risk and quorum. It is a node report, not a light-client proof. Only use opaque reviewed commitments. The optional local command `msl poes-signals signals.json` accepts a JSON array of up to 4096 unique Owner values with optional Device, Router, ISP, Hosting and Correlation fields, all lowercase 32-byte hex commitments. Shared values never trigger consensus penalties. Do not publish raw personal or network data.

### Proposal format

Use PoProposal in poes.go and the fixture in poes_test.go. Sequence starts at 1. Epoch is the current membership version. At must be a multiple of 64 with at least 128 blocks of notice and at most 4096 blocks from the prior height. No changes of membership while scheduled. Owners maps every current account to a distinct reviewed commitment. Tiers defaults to tier 0. Policy contains Floor and Exposure in base units (100 million per MSL), Enforcement and Value in basis points, Slash in 5000–10000 basis points, CodeHash and Manifest as lowercase 32-byte hex digests. The latter two bind what was approved but cannot prove the running software matches.

Use `msl poes-message proposal.json NETWORK` for hex of the exact unsigned payload. Independently review all fields and decode hex before external signing. Keep null and empty maps consistent. Existing Ballot5 admin signatures must cover strictly more than two thirds of the current seats. Submit only after coordinated approval as a standalone Item5 with PoES set and Votes included via POST /v5/submit using application/json. Verify inclusion and activation independently. A queued response is insufficient.

### Sandbox choices and limits

* New, beginner, standard, trusted and high risk tiers lock 100%, 95%, 80%, 70% and 100% for 365, 180, 180, 90 and 365 days respectively. Round down locked units and credit the remainder. Maturity uses end of UTC consensus day. Changes affect future lots. Existing reviewed standbys start observation at activation. A lapsed observer needs fresh review.
* Only authenticated ABCI duplicate votes within 150 days and within the key's active heights open a case. One case per banned key, scoped to network, key and offense height. ABCI does not expose vote type and round here. Only complete lots ending before the offense qualify. Same-day grouping can reduce eligible loss. A 14-day freeze ends in automatic settlement with no appeal override. Exit requires a certified roster update. An application ban alone cannot remove voting power.
* Levels 1–5 indicate normal, missed votes, economic restriction, banned member and insufficient unbanned seats. Levels 3–5 restrict new large transfers, large invoice creation, mandates and selected protected, scheduled and simulated international transfer paths. They do not suspend the entire ledger or revoke previous authorizations. Actual finality still requires CometBFT quorum. The level is not a connectivity measurement.
* The loss scenario uses the weakest 2Q−N reserves, discounted for enforcement, penalty and value. With 301 independent equal seats, Q=201, intersection=101, reserve 144000 each, enforcement 90%, full penalty and full value, modeled loss is 13089600 against exposure 3000000. **4.3632× falls below 5×.** This is a sensitivity calculation, not a guaranteed cost or an attack forecast. Correlation, unavailable evidence, price collapse and partial lots may lower it further.

## Release gates

G0 still requires a verified current database and encrypted restore. G1 local accounting, replay, maturity and persistence tests cover part of ledger assurance. G2 needs fault injection, partitions and membership recovery. G3 needs real signer failure drills. G4 needs broader economic scenarios and calibration. G5 needs isolated network resilience testing. G6 needs distributed 31/100/301-node runs and 100k, 1M and 10M signed transactions with latency percentiles, throughput, errors and resource data. Current roster limit remains 32. G7 requires independent audit, remediation, rehearsal, governance approval and staged testnet rollout. No production or throughput claim is made.
