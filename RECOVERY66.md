# Replica failover for observer-only recovery (operator command)

This is an offline disaster-recovery command for the existing encrypted
`recovery65` workflow. It performs **automatic selection of a verified
replica pair during one explicitly invoked command**, not an always-running
monitor, scheduled job, validator failover, production deployment or key
recovery. It never starts a validator or signer, writes sign-state/key
material, changes the original chain, or overwrites an existing destination.

## Before a recovery

Follow RECOVERY65.md for the independently reviewed latest signed chain
checkpoint and stopped/fenced signer's last H/R/S and exact sign-state
digest. Keep that review outside every backup location. It is the trust
anchor, not a property supplied by a replica. Never lower the review to
match an older backup. Rotate the reviewed pin separately using the signed
rotation review if membership has changed.

Maintain at least two explicitly configured complete recovery65 backup
pairs on separately protected storage. Each pair consists of an encrypted
chain-state bundle and the separately encrypted exact validator last-sign
state bundle, both encrypted against **the same independently reviewed
current checkpoint/HRS anchor**. Separate chain and signstate backup keys
remain distinct; the replica copies in one plan use those same two
protected backup-class keys. Use independent fault domains and do not use
validator private keys for either encryption key. The tool reads only
the explicit backup key files and encrypted artifacts. The tool never
reads or activates a validator key or signer home.

An operator may independently encrypt each pair with backup65 or copy each
encrypted bundle byte-for-byte to its assigned replica storage. A copy must
be an actual distinct file, never a hardlink or symlink alias. Keep backup
files 0400/0600 and their parent directories private (0700). Every chain and
sign-state bundle in the plan must have its own non-nested private directory,
separate from the review, plan, keys and observer destination parents.

## Explicit replica plan

Create a private 0600 plan JSON with **absolute, clean, non-symlink paths**.
These are example paths only, not configured or provisioned destinations:

```json
{
  "Version": 1,
  "MinimumValidPairs": 1,
  "Replicas": [
    {
      "Name": "primary",
      "ChainBundle": "/protected/storage-a/chain/state.enc",
      "SignBundle": "/protected/storage-b/signstate/state.enc"
    },
    {
      "Name": "secondary",
      "ChainBundle": "/protected/storage-c/chain/state.enc",
      "SignBundle": "/protected/storage-d/signstate/state.enc"
    }
  ]
}
```

Version 1 supports two to sixteen named pairs. The operator explicitly
chooses the minimum number of valid complete pairs. One means an available
verified fallback is sufficient; two or more requires matching copies
before publication. Replica count is a backup-availability requirement,
**not** the validator consensus quorum. Every counted pair is independently
verified against the exact same reviewed signed checkpoint; a valid
cryptographic quorum still comes from the original consensus proof.
Path/inode checks cannot establish physical independence, storage account
ownership or geographic redundancy: those are separate deployment tasks.

Do not list alternate spellings, symlinks, hardlinks, duplicate files or
overlapping/nested custody directories to meet the minimum. Such aliases
reject the whole plan rather than count as independent backups.
Missing/unavailable or cryptographically damaged regular backup copies
are skipped and logged by their configured operator label. A pair is not
counted if either of its two files is missing, invalid, or altered during
verification. One cannot substitute a signstate from another review.

## Run once

In an offline operator-controlled environment:

```sh
./msl failover-observer66   /private/review/latest.json /private/plans/replicas.json   /private/keys/chain-backup.key /separately-protected/keys/signstate-backup.key   /private/observer-recovery/new-observer
```

The destination must not exist, and its existing private parent must be
separate from all input and replica custodial directories. No trust inputs
or replica contents are derived from the destination. The command checks
every configured pair, uses the recovery65 AEAD and signed-checkpoint/
canonical CometBFT last-sign-state validation, and evaluates the threshold.
The first valid pair in explicit order is selected **only if all other
valid pairs agree on the authenticated state, founding and signed block/
part-set identity**. Even individually valid quorum-signed records with
the same application root and height but different signed block identities
cause the command to abort for operator investigation. Do not resolve such
a conflict by choosing a preferred replica or lowering the minimum.

If the threshold and consistency checks pass, the command publishes a fresh
partitioned mirror generation from the verified in-memory record (it does
not reread or alter the selected backup), then reopens and verifies it.
No signer-state file, key, genesis replacement, payment DB change or
validator activation is created. A failed check before publication creates
no observer. A filesystem failure during the final new-directory
publication may leave an incomplete directory; it must not be treated as
usable until verified. Inspect it and use a different fresh path, never
overwrite a previously existing observer.

This restored mirror is historical signed state: do not serve it as fresh
wallet proof without verifying the latest signed state/current trusted
proof41 floor. Continue using existing independently reviewed observer
and signer recovery procedures. The review is only as current as the
independent protected reference; a privileged rollback of both the
reference and every copy cannot be detected by this tool. Keep separate
latest checkpoint and signer high-water records, prove old signer fencing
before any authorized signer recovery, and maintain protected backup keys.
No actual remote storage, HSM recovery, live hosts, cloud account, signer
restart or automated service takeover was configured or tested.

## Tests

```sh
CGO_ENABLED=1 go test -count=1 -run '^(TestFailover66|TestRecovery65)' -v .
```

The disposable fixtures create a valid four-validator signed founding and
quorum-signed snapshot with an exact CometBFT signer state. They check
two-pair restore, single-pair failover from damaged/missing primary, threshold
refusal, wrong current checkpoint/HRS, duplicate/symlink/hardlink/custody
aliases, key reuse, no overwrite, no signer artifacts, source preservation,
and conflicting **individually valid quorum-signed block identities** with
the same application root. An optional freshly built disposable
`MSL_FAILOVER66_QA_BINARY` runs the same failover tests through the real
entrypoint. No production signer key or live state is used.
