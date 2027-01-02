# Governed full-roster preparation fallback (P1, disabled by default)

The existing unified chain has one committed global state and one CometBFT
finality mechanism. Its shard committees only precheck an operation before
submission; every validator still validates and executes the full state. A
tiny committee (e.g. two members) can therefore block a transfer when one
member is unavailable even if enough global validators remain online.

## Optional fallback

- A new **PoPolicy.FullRosterPrepare11** flag is omitted when false; existing
  states, proposal serialization and MSL11/prepare signatures remain
  compatible. Source support alone does not turn it on. Activation and
  deactivation require the existing signed PoES policy quorum, sequence,
  activation-height and membership-epoch checks. Review the binary and
  coordinate deployment to all validators before proposing the opt-in.
- The collector tries the unchanged affected-committee certificate first.
  Only if that cannot form and the policy is already committed as active does
  it try the additional /v11/prepare-full endpoint on admitted roster peers.
  The endpoint performs the same transaction/state checks, including fee,
  authorization, nonce projection and account rules, and uses the same guard
  request weight. Before a second fan-out, the collector checks the local
  transaction state and refuses if fewer endpoints are configured than the
  required quorum. Existing read-only restrictions and peer quarantine remain.
- The certificate explicitly identifies the full-roster mode. Votes use a
  separate signing domain (MSL11/full-prepare) over the full request,
  network, membership version, layout revision/count and active policy
  sequence. Old or legacy-domain votes are not reused. Every vote must be
  from a distinct currently admitted duty key of valid length and must
  verify cryptographically.
- The required count is the larger of floor(2 * roster_size / 3) + 1 and
  the sum of the original thresholds of the distinct affected committees.
  Thus the full-roster certificate never reduces the numerical threshold
  even when quorum rounding makes a cross-lane operation stricter. With
  eight validators and four two-member committees, a cross-lane prepare
  can proceed with six verified roster votes even if one affected
  committee is unavailable. With four validators and two two-member
  committees, a cross-lane operation can still require all four votes.
  Multi-account operations touching all tiny committees can likewise
  retain their stricter original threshold.
- Legacy certificates and the legacy signature domain are unchanged.
  The optional mode cannot be stripped by the older compact encoding:
  canonical round-trip failure preserves JSON carrying the mode. Final
  block validation, replay/nonce enforcement, transaction execution,
  ledger accounting, proof verification and global consensus remain
  unchanged.

## Boundaries

This is not independent shard consensus, a new genesis, a validator-set
change, automatic membership replacement, or a reduction in CometBFT
quorum. It does not fix physical node availability or a validator network
with insufficient honest live participants. A second prepare round
increases request fan-out, time and possibly transaction bytes; existing
limits still apply. A roster, policy sequence or shard revision change can
invalidate an in-flight certificate; retry from fresh verified state.
A production activation needs a coordinated upgrade and an isolated
network rehearsal of mixed-version rejection, activation, outages,
performance and rollback. No production activation is performed here.

## Verified tests

The new Go tests exercise signed opt-in and opt-out scheduling, ordinary
preparation unchanged, offline committee peer (seven and exactly six live
roster peers accepted; five refused), both directory and static endpoint
selection, outsider/duplicate/old-domain/old-policy rejection, atomicity,
replay rejection, no count reduction in rounding-sensitive cross-lane
cases, and compact wire compatibility. Historical ledger tests continue
to verify the original 140 linked blocks and both signed state roots.
The HTTP test uses localhost test validator handlers, not public or
production nodes.
