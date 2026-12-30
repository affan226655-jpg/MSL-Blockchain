# MSL Core 42 · PoES recovery and hybrid checkpoint checks

This is an opt-in application upgrade. It keeps CometBFT block production,
Ed25519 block votes, proposer rotation and the strict full-set threshold.
With eight equal voters, six votes are required. A recovery committee has
no independent finality. No deployment, new genesis, key ceremony or live
policy vote is part of this release.

## Activation and safety

Upgrade every replica and replay historical state before submitting any
new message. Earlier binaries do not understand these fields. Absent
fields are omitted from canonical JSON. The existing signed archive at
height 140 is a compatibility check, not live activation evidence.

Use the existing [PoES policy process](POES37.md). The optional
Policy.Beacon42 object contains Participants (4–32) and Draw, a JSON
array of base64-encoded BLS12-381 G2 public polynomial commitments.
Its length must be floor(2N/3)+1 for N beacon participants. Use independent
threshold operators and an externally reviewed distributed key generation.
The application checks the public configuration and signature. It cannot
establish that a dealer discarded secrets or that people are independent.
Use separate keys from genesis, voting and wallet keys. No private shares
belong in the repository. The policy needs the existing operator quorum,
reviewed owner commitments, budget checks and delayed epoch activation.
Governance can rotate or disable the beacon in a later policy. A pending
recovery temporarily blocks policy updates.

## Authorized recovery

1. Keep a qualified standby on the existing heartbeat and reserve program.
   The reviewed operator must meet the PoES observation period and tier
   floor. If reviewer approvals are enabled, include an Admission38 valid
   at scheduling and at execution. Use a target height divisible by 64,
   between 4 and 256 blocks ahead of inclusion.
2. Use the current policy sequence, membership version and network hash.
   Run `msl draw-message42 NETWORK SEQUENCE VERSION HEIGHT`. External
   threshold signers sign the base64url-decoded bytes with the Kyber G1
   threshold scheme. Submit unique public signature shares as a JSON
   array of standard base64 strings. Run
   `msl draw-combine42 NETWORK SEQUENCE VERSION HEIGHT BEACON PARTS`.
   BEACON is the public Beacon42 object. The command checks shares and
   prints the Recovery42 object. Before enough shares are available, the
   draw depends on the threshold trust assumption. Early signing or
   withholding is possible. Results are public, not a secret election.
3. Prepare a normal Change5 swap with the outgoing Member, standby digest
   in Swap, Epoch equal to membership version, Add false, empty Review,
   Recovery42 and optional Admission. Inspect the committee using
   `msl committee42 SIGNED_RECORD NETWORK PIN CHANGE`. The signed
   checkpoint must reflect the active policy. Eligible voters exclude the
   outgoing operator, banned or exited members, underfunded operators and
   those already subject to replacement. Rank eligible accounts by the
   domain-separated beacon digest. Select max(3, ceil(N/3)) accounts.
   In a four-member roster all three remaining accounts must participate.
4. Run `msl recovery-message42 CHANGE NETWORK` and independently inspect
   the proposed action. Authorized administrators sign the decoded bytes
   with both Ed25519 and ML-DSA-65, in the existing Ballot5 format.
   Combine identical signed Change5 files with `msl motion HOME FILE...`.
   Submit via the private governance path. The public payment gateway
   does not accept governance messages. Require a full-set quorum plus
   more than two thirds of the selected committee. For eight members
   this means at least six eligible approvals including the three selected.
   The same signer can count toward both thresholds.
5. At the target block, after ordinary transactions and PoES accounting,
   the application consumes the plan once. It revalidates authorizations,
   committee, version, queue priority, probation, reserve, expiry and
   replacement evidence. An eligible swap emits one removal and one
   addition together with the standard Comet delay. A healthy outgoing
   operator or failed check expires the plan with no replacement. An
   already halted network cannot advance to this height. The original
   quorum must remain available. No private keys are recovered or cloned.

## Monitoring and independent verification

GET /v42/consensus reports application membership, required votes,
PoES and recovery flags, scheduling, model readiness and findings. Allow
for the standard two-height Comet validator change delay. A Rust first-order
Markov model fits missed/signed transitions to the preceding votes and
scores the latest eight with a predictive tail probability. Monitoring
uses up to 64 observations, starts at 32, and flags at least three misses
with a score of at least 0.99. Restart and roster changes reset history.
Existing correlation and unexpected-miss checks remain. Scores are local
statistical warnings only. They never affect app hashes, voting or penalties.

The private scan-watch40 worker requires supplemental operator approval
when Beacon42 is active or either local hybrid setting is present. Set
HybridPin42 to an independently verified operator roster digest from
`msl operator-pin42 SIGNED_RECORD NETWORK PIN` and Approvals42 to a
private directory. Store the existing endorse12 Ballot5 objects as a JSON
array in ROOT.json where ROOT is the lowercase checkpoint state digest.
Keep these settings pinned even after policy changes. With both mirrors
agreeing, a missing, changed or insufficient approval set stops advancement.
Operators must explicitly revalidate both pins after membership changes.
The public Explorer and ordinary wallet proofs do not verify these extra
endorsements. This does not make CometBFT or the entire network quantum safe.

## Reproduce

Use the native Go and Rust build dependencies from the repository.

```sh
make libengine.a
go test -count=1 -run 42 -v .
go test -count=1 ./...
go vet ./...
rustc --edition=2021 --test engine.rs -o /tmp/msl-engine-tests
/tmp/msl-engine-tests
```

The tests use disposable keys and signed historical evidence. They cover
beacon subset consistency, quorum and replay checks, missed-vote patterns,
healthy cancellation, state round trips, deterministic ABCI replacement,
old archive verification and hybrid checkpoint gating. Independent review,
actual DKG, validator rollout, network partition and sustained multi-host
testing remain release gates for public use.
