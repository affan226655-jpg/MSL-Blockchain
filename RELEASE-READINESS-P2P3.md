# P2/P3 · release readiness evidence

This checklist does not authorize a mainnet upgrade, create a new genesis, or
alter consensus. Run on disposable synthetic fixtures and private staging
infrastructure. Preserve the existing genesis, chain ID 91938236, network hash
891403c3ba9438ab0b930019b60e2cc6fe152c1a2bba8d6839348611801d2ad5, balances,
supply, history, validator signing locks and migrations. Never use production
keys in benchmark fixtures.

## Repeatable local checks

From the repository root and with the documented Go/Rust/C dependencies:

```sh
make libengine.a
CGO_ENABLED=1 MSL_TCP_COUNT=4096 go test -count=1 -v -run 'TestDifferentialP2|TestPoESSensitivityP2|TestSignedTCP12|TestMirror49' .
rustc --edition=2021 --test engine.rs -o engine-tests
./engine-tests
make stress STRESS_ARGS="--count 100000"
```

Record command, exact release commit, toolchain, CPU/memory, duration, counts,
and outcome. Report **local synthetic execution throughput**, not blockchain
network TPS. The differential test compares four lane counts against serial
execution (both share the Rust arithmetic kernel) and checks whole-batch
rejection, conservation and no writes/fees on invalid inputs. Its deterministic
fixture seeds are publicly known and must never be used for real accounts.
The TCP test only exercises localhost transport and signed workload scheduling;
the Rust stress tool excludes signing, consensus, database, WAN, RPC and
wallet latency. The mirror test verifies disposable snapshot integrity and
restoration; it is not a validator disaster-recovery exercise.

The PoES test checks reserve distributions and sensitivity to value, enforcement,
slash and payment exposure across roster sizes 4–32. A zero value factor or
zero enforcement probability produces zero modeled loss. The weakest quorum
intersection can contain small/zero reserves even when aggregate reserves look
large. A passing test verifies arithmetic, not the validity of operator
independence, enforcement assumptions, reserve valuation or adequate security.

## Production activation gate (manual, fail closed)

Do not mark a release production-ready while any mandatory gate is unknown,
missing, failed or only simulated. Each gate needs dated evidence tied to the
release commit and reviewed by accountable operators. No claim of external
independence may be based on local containers, multiple processes on one
physical host, or a self-audit.

| Gate | Required evidence |
|---|---|
| Identity & continuity | Signed preflight from independently trusted pins; unchanged identity/supply/history; tested compatible migration; explicit operator approvals. |
| Independent security review | Third-party source/protocol review and retest of critical/high findings, including governance, signer, economic and payments failure paths; signed remediation disposition. |
| Independent hosts/WAN | Approved isolated deployment on multiple independently controlled hosts/regions; partition/rejoin, bounded load, validator failover, public RPC isolation, latency, packet loss, clock skew and quorum availability measured; no network attacks against third parties. |
| Physical signer custody | Real supported HSM, nonextractability and provenance, access controls, fencing, key rotation, persistent vote locks and documented disaster recovery verified without exposing private keys. SoftHSM is only an interface test. |
| Recovery | Independent encrypted storage and offline key custody; successful clean staging restore from actual retained data; trusted expected height/root and measured RPO/RTO; no validator rollback or double-sign. |
| Operational change control | Signed activation authorization, monitoring/alerts, per-node readiness and rollback/migration plan with no prohibited downgrade; release artifact checksums. |
| Economic review | Independent ownership and reserve checks; realistic loss, value, enforcement and exposure sensitivity; a documented response to weakened/unknown parameters. |
| Workload | Real staging signed transactions under representative workloads; record attempted, accepted, included, finalized, rejected and expired separately; p50/p95/p99 finality, CPU, peak RAM, disk growth, failure recovery. No extrapolation from execution-only benchmarks. |

These gates require actual infrastructure and independent reviewers. Passing
unit tests or local synthetic stress cannot close them, and no public-network
load, real-value payments or mainnet policy changes are needed to run the local
checks above.

### Additional bounded local kernel runs
The same Rust arithmetic stress harness also completed 1,000,000 transfers
(874,462 cross-lane selections, 31,371 synthetic batches, 24.198 seconds) and
10,000,000 transfers (8,745,182 cross-lane selections, 313,690 synthetic
batches, 59.054 seconds) with balance conservation and nonce checks PASS.
Runs share a local host with other tasks; the measured kernel rates are
not comparable to a distributed blockchain TPS measurement. These are
synthetic unsigned kernel transfers, not ten million signed transactions,
durable blocks or independent multi-region consensus. Production gates
above remain mandatory.
