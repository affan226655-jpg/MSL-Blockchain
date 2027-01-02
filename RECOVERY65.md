# Signed recovery bundles (operator-only)

This is a separate offline backup and verification workflow for the existing
unified chain. It does **not** start operators, restore validator homes,
activate a signer, launch a new genesis, change pin or network identity,
copy private validator keys, or reset any vote lock.

The existing archive9/backup13 and mirror mechanisms remain unchanged.
Unlike backup13's pinned historical rehearsal, this workflow requires an
explicit independently reviewed signed checkpoint for the actual network and
current validator set. Do not bypass failed verification by editing a pin,
deleting signer state, changing a checkpoint, resetting locks, or creating
a replacement chain. Never use a historical bundle as a fresh wallet proof.

## Independent review and separate custody

1. Keep the current chain and every validator signing identity unchanged.
   Stop and fence the original validator signer before capturing sign state.
   A human operator must verify no other process, host, token or failover
   instance can use that signing identity. This offline tool cannot detect
   another running remote signer or prove latest key custody.
2. Obtain a complete `Record111` with the authenticated founding material,
   application state at height H and the canonical quorum-signed CometBFT
   header at H+1. Use the existing `inspect11`, `certify11`, `verify11`
   and trusted operator/archive workflows. Verify the full network hash,
   current pin, exact root and height independently; never trust a pin from
   a random API. Preserve the highest independently observed checkpoint
   separately from the archive. Only proceed with the latest independently
   reviewed checkpoint, not an arbitrary older signed state.
3. Obtain an exact **separately staged** copy of the stopped signer's CometBFT
   `data/priv_validator_state.json` in a private directory (0700) containing
   **only** that 0600 file. Do not give the tool a validator home, a key file,
   hardware-token credential, operator key, or node backup. This workflow is
   specific to CometBFT `FilePVLastSignState` in the unified chain, not the
   historical custom `sign.state` format. Missing or initial zero signer
   state is not recoverable through this workflow.
4. Independently record, and protect separately from both backup locations:
   current chain checkpoint height/root, current validator set pin, the
   signer's exact validated public key (hex), actual last signed height,
   round and step, and SHA-256 of the exact staged sign-state bytes. Compare
   the signer high-water mark with the independent operator/signer audit
   record; a record copied from an untrusted backup is not an independent
   trusted reference. The sign height must be at least H+1. The tool will
   reject a signer H/R/S that is older than its known signed checkpoint
   precommit, even if the older signature is cryptographically valid.
5. Keep independent random 32-byte chain-backup and signstate-backup
   encryption keys under separate offline custody. The two raw key files
   must be 0400 or 0600 and have different contents, and must never be any
   validator private key. Use separate private storage locations for the
   encrypted chain and signstate bundles and for the independent review.
   No key or secret is sent to Git, the gateway or network.

Example independently reviewed JSON shape (the hashes shown as descriptions
are **placeholders**, not valid values):

```json
{
  "Version": 1,
  "Network": "full independently verified network hash",
  "Pin": "independently reviewed current validator set hash",
  "Root": "exact independently reviewed application root",
  "Height": 100,
  "ValidatorPublic": "32-byte public validator key as lowercase hex",
  "SignDigest": "SHA-256 of exact staged last-sign file as lowercase hex",
  "SignHeight": 101,
  "SignRound": 0,
  "SignStep": 3
}
```

Maintain this review in a separate private 0600 or 0400 file. A newly obtained
record must be monotonic compared with the operator's existing independently
protected checkpoint and signer floor. Never lower the reference to make an
older archive pass. If validator membership has changed, complete the
independent signed pin-transition review first; this tool never auto-adopts
a validator set. Do not roll back both backup and its trust reference.

## Offline creation and verification

With the reviewed files and separate key files explicitly provided:

```sh
./msl backup65 REVIEW.json SIGNED_RECORD.json   /private/staged-signstate/priv_validator_state.json   /private/keys/chain-backup.key /separately-protected/keys/signstate-backup.key   /private/chain-vault/state-101.enc /private/signstate-vault/sign-101.enc   stopped-fenced

./msl verify-recovery65 REVIEW.json   /private/chain-vault/state-101.enc /private/signstate-vault/sign-101.enc   /private/keys/chain-backup.key /separately-protected/keys/signstate-backup.key
```

The output parents must already exist as distinct private directories that
are not nested. The review, key, signer input and signed-record files must
not be located in either backup destination. No output is overwritten.
Acknowledge `stopped-fenced` only after the actual operator has confirmed
fencing; this is explicit acknowledgment, not automated proof of fencing.
The tool reads only the named staged sign-state file, verifies its exact
digest, member public signature, canonical CometBFT vote/proposal signbytes,
chain ID, height, round and step. It checks the old known commit signature
where applicable. No validator private key is accepted or required.

The encrypted bundles use separate AES-256-GCM/HKDF domains, random nonce
and salt, and authenticated reviewed metadata. The chain bundle contains the
complete typed signed public-state record, compressed inside encryption;
the signer bundle contains the exact verified sign-state bytes, separately
encrypted. Creation reopens and verifies both output files before success.
If the second write or verification fails, there can be a partial first
file: **do not treat it as a complete pair**, do not overwrite it, and
review/discard that incomplete attempt before using new filenames.

Verification checks both independent keys, the exact review, founding
certificate, full network, validator pin, signed application root/height
and the signer record. A change to the review, an old backup, wrong key,
ciphertext damage, wrong member/network or inconsistent H/R/S is rejected.
The chain checkpoint and signer anchor are verified as a particular reviewed
record, not evidence that no later blocks or votes exist.

## Observer-only restore rehearsal

Use a new directory under a private parent separate from the backup
location. The tool refuses an existing destination.

```sh
./msl restore-observer65 REVIEW.json   /private/chain-vault/state-101.enc /private/keys/chain-backup.key   /private/recovery-drill/new-observer
```

This decrypts and verifies the reviewed chain checkpoint and publishes
a partitioned non-signing mirror generation using existing mirror12 logic.
It **does not** produce a complete CometBFT node directory or a signer home.
No validator key, operator key, duty key, signing lock or last-sign-state
file is written. Test the signed mirror against an independently trusted
observer floor; it is historical, not a fresh proof until current signed
state is verified. If publication fails, the new directory may exist but
must not be treated as a verified restore; use a fresh directory after
reviewing the failure. No live state is overwritten.

The signstate backup is verification only: this command deliberately offers
no signstate extraction, key copying, automatic signer-state installation
or validator restart. A validator recovery must separately reconcile the
latest signed network, all signer locks and key custody, ensure the former
signer stays fenced, and use an authorized operator-reviewed recovery/
rotation procedure. If that cannot be proven, remain non-signing. No
hardware token, remote signer, multi-server deployment or backup storage
was provisioned by this code. It cannot prove availability of remote
backup replicas, credentials, complete Comet block history, HSM disaster
recovery, or protection against a privileged rollback of both data and the
independent latest reference. Encrypt/retain multiple independent copies
and rehearse restoring an observer, never the live validator identity.

## Tests

```sh
CGO_ENABLED=1 go test -count=1 -run '^TestRecovery65' -v .
```

The tests generate a disposable four-validator BLS founding certificate,
a valid unified ledger snapshot and a genuinely quorum-signed Comet
checkpoint; they do not read or use any live signer key or state. They run
the recovery command paths with distinct disposable keys and separate
directories, reopen both encrypted bundles, restore the signed observer,
confirm exact ledger preservation and absence of signer/key files, and
reject incorrect network/pin/root, old trusted height, earlier valid
precommit/prevote state, wrong-chain signature, duplicate/ambiguous JSON,
wrong key, modified ciphertext, identical keys, unstaged signstate input,
missing fencing acknowledgment and an existing output/restore path.
An optional test execution with an explicit freshly built disposable
`MSL_RECOVERY65_QA_BINARY` exercises the actual CLI executable.
