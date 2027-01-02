# Governed minimum-size prepare committees (P2)

The unified blockchain has one global state and one CometBFT finality layer.
Shard prepare committees validate transactions before global ordering; these
are not independent shard consensus groups. Two-person prepare committees
require both members, making a single unavailable peer sufficient to block a
transaction despite the global roster having enough validators.

The optional PoPolicy.ResilientCommittees11 field is omitted when false.
Existing history, genesis, network identity, old policy signatures and legacy
certificate encoding are unchanged by default. The flag uses the existing
signed/scheduled PoES governance proposal lifecycle, with no change to global
consensus, validator registration or key custody. Source support alone does
not activate it.

When committed active, the deterministic prepare layout uses:

- Minimum four distinct validators per committee (the global roster already
  has a four-validator lower bound).
- Maximum lane count is the largest power of two in {1, 2, 4, 8} for which
  roster size is at least four times the lane count. Four to seven validators
  use one global lane; eight to fifteen support up to two; sixteen to
  thirty-one support up to four; thirty-two support up to eight.
- If the roster shrinks or policy activation makes the existing layout too
  wide, the committed block's new layout immediately merges to the cap,
  resetting rolling load history. No operator/offline count, local telemetry,
  peer reports, endpoint availability, or wall clock can change consensus
  layout. With sufficient roster and existing load thresholds, lanes can
  split; idle contraction keeps the historical two-lane minimum whenever it
  already has two or more supported lanes.
- Each committee still requires strictly more than two thirds of its current
  members, including the single global lane. A four-member single lane
  requires three signatures, tolerating one unavailable member; a legacy
  cross-lane transfer between two two-member committees had required all
  four. This is a governed partition change, not a lowering of global BFT or
  per-committee quorum rules. Existing P1 full-roster fallback remains
  governed separately and computes the larger threshold for the currently
  committed layout.
- Layout/revision, roster/version and policy transitions invalidate prior
  certificates. The new layout is produced at the activation block's end;
  transactions *within* that transition block are still validated against the
  pre-transition prepare layout. Governed opt-out restores the historical
  two-lane minimum if previously merged to one.
- Active /v11/shards status includes minPrepareCommittee and
  maxResilientLanes. The default-disabled response is unchanged.

No automatic production activation, live validator changes, new genesis,
reduced finality quorum, arbitrary consensus transitions, or independent
cross-server shard execution is introduced. Larger committees can increase
prepare fan-out/cost; same-lane and cross-lane throughput must be measured
after coordinated upgrade on an isolated network. Physical node availability,
correlated outages, adversarial validator placement, and multi-host production
deployment remain separate risks.

Local tests cover all supported roster sizes 4–32, high load and forced merges,
signed PoES activation/opt-out, signed member removal triggering a safe merge,
one-lane actual HTTP prepare collection with one unavailable endpoint,
rejection with two unavailable, unchanged pre-activation behavior, stale
certificates, actual application/nonce replay, and preservation of historical
ledger evidence.
