# Testnet operator checkpoint and recovery preflight

This is **verification only**, not an automatic validator-pin rotation, not a
production migration, and not a deployment. The existing payment API still
rejects a configured pin/network differing from the existing database binding.
Do not reset that binding, clear checkpoints, delete receipts, replace the
genesis, or re-create a database to bypass it.

## Review a proposed validator change

1. Stop the payment API and every reconciliation and webhook writer. Block new
   payment submissions while reviewing. Keep the existing network, genesis,
   balances, history, validator signing state and all databases intact.
2. Have operators independently agree the original network hash, old pin,
   old state height/root, proposed new pin, and new state height/root.
   Use authenticated operator records and compare independent operators; never
   use a pin suggested by a wallet endpoint. The old state height must cover
   all previously observed payment DB checkpoints and receipts.
3. Collect the complete signed header history between the two checkpoints,
   including each current validator set's public keys. Each checkpoint must
   include a wallet proof for the constant public probe address
   `p5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`. Its application state
   height H is signed at CometBFT header height H+1. The old proof is archival;
   the newest proof must satisfy the standard 90-second freshness window.
4. Create an independent review JSON and an evidence JSON in private storage.
   The examples below intentionally use placeholders, not valid pin hashes.

Review JSON:

```json
{
  "Version": 1,
  "Network": "independently verified full network hash",
  "OldPin": "independently verified old validator hash",
  "NewPin": "independently reviewed proposed validator hash",
  "OldRoot": "trusted old application root",
  "NewRoot": "trusted new application root",
  "OldHeight": 100,
  "NewHeight": 103
}
```

Evidence JSON shape (use the exact full existing `light6.Proof` objects and
signed CometBFT JSON, with public key byte arrays encoded as Base64 strings):

```json
{
  "Version": 1,
  "Old": {"Meta": {}, "Rows": {}, "Branch": [], "Signed": {}, "Keys": []},
  "New": {"Meta": {}, "Rows": {}, "Branch": [], "Signed": {}, "Keys": []},
  "Intermediate": [
    {"Signed": {}, "Keys": []},
    {"Signed": {}, "Keys": []}
  ]
}
```

In this example, Old signs state 100 at header 101; Intermediate must be
headers 102 and 103 in exactly that order; New signs state 103 at header 104.
The verifier checks the old independently pinned set, full network hash,
both trusted roots/heights, every header's signed block and quorum (>2/3),
previous block ID, previous canonical commit hash, authenticated
`NextValidatorsHash`, and monotonically increasing heights/timestamps.
The current endpoint must have a fresh signed Merkle proof. It refuses an
uncommitted self-authenticating new set, disconnected branch, gaps, duplicates,
rollback, incorrect pins, wrong network, or signatures below quorum. Both
ends must match independently reviewed pins. A pair of valid proofs is **not**
enough. Evidence is bounded to 2048 successive header steps and 32 MiB.

No supported historical header-transition bundle is presently automatically
exported by proof41, mirror12, or paymentapi. Operators must obtain **all**
canonical commits and public rosters from trusted archived sources. If even
one is missing, the preflight fails; do not infer, skip or self-sign it.

## Independently restore a payment backup

Take the backup after stopping all writers. Use existing authenticated
database access, encrypted backup storage, separate protected restore
credentials and a new, separately named isolated restore database. Keep
the original database and the backup intact. Restore using the normal
PostgreSQL backup workflow. Never use a production or validator database;
the preflight itself is testnet-only.

Set `MSL_PAYMENT_DATABASE_URL` and `MSL_PAYMENT_BACKUP_DATABASE_URL` in
the private operator environment (prefer restricted read-only credentials;
never print them or place passwords/validator keys in the review files).
Then run from the repository root:

```sh
CGO_ENABLED=0 go build -trimpath -o payment-pin-preflight ./cmd/payment-pin-preflight
./payment-pin-preflight -anchor REVIEW.json -evidence EVIDENCE.json -writers-stopped
```

The flag records the operator's explicit stop acknowledgment; it cannot
itself prove external services are stopped. Both connections must be
distinct, separately named databases, with exact existing old-network/old-pin
bindings. The tool uses read-only repeatable-read transactions and refuses
newer/conflicting persistent checkpoint floors or receipts beyond the old
trusted checkpoint. It compares every public base table, including all
required payment, receipt, refund, receipt archive/quarantine, outbox, auth and webhook tables, against
the restored copy; row SHA-256 digests run inside PostgreSQL. It also compares
column/default, constraint and index metadata. It does not print row data,
DSNs, credentials, payment packets or customer details.

A pass shows the logical payment DB contents and checked schema definitions
match the separately restored copy. It does not prove full-cluster disaster
recovery, encryption/retention, backup key custody, roles, grants, procedures,
triggers, sequence state, validator keystores or off-database configuration.
Keep independent backup copies and separately verify those requirements.
A failed check is a maintenance stop, **not** permission to clear state.
The CLI makes no state mutation, repin, backup creation or restore itself.

After a successful review, separately review a coordinated deployment and
transactional binding migration under operator control. Such a migration is
**not** implemented by this preflight. Existing paymentapi startup safeguards
remain; do not run ad-hoc SQL to force a new pin. Recheck a fresh new signed
proof at deployment time; preflight freshness is only checked at invocation.
Do not promote this testnet configuration or evidence to mainnet.

## Optional proof41 durable observed checkpoint floor

Existing configurations with no `Floor` preserve legacy behavior. A
deployment needing restart rollback protection must configure all of the
following fields (in addition to existing Network/Pin/Mirror/Listen):

```json
{
  "Floor": {
    "Path": "/dedicated-private-state-dir/checkpoint-floor.json",
    "TrustedHeight": 100,
    "TrustedRoot": "independently reviewed application root"
  }
}
```

Create a **separate private** (0700) service-owned directory containing
only `checkpoint-floor.json` (mode 0600), outside any mirror or validator
home. Configure the service to permit writes only to that dedicated state
directory, with mirror remaining read-only. The operator creates the initial
file from the independent trusted checkpoint:

```json
{
  "Network": "same full configured network hash",
  "Pin": "same independently reviewed configured pin",
  "Height": 100,
  "Root": "same independently reviewed application root"
}
```

Use a distinct state file/directory per proof worker, not a shared runtime
file. On startup proof41 validates the file and anchor; it never creates
a missing file. After verifying a new signed generation, it atomically
writes and fsyncs the higher height/root **before publishing the view**.
Refresh and serving fail closed on regression, same-height conflict,
missing/mismatched floor or pin, or incompatible persisted state. An
unverified mirror cannot advance this record. Stop and investigate orphaned
temporary files or unexpected entries in the floor directory, never remove
the floor to force service startup. The operator must preserve and compare
the latest durable floor at upgrades, backup and restore. A privileged
rollback of both data and an old floor remains outside the protection
boundary; maintain an independently stored latest trusted anchor/height.

The optional protection does not automatically rotate any pin. A new
configured pin must have its own independently reviewed floor and successful
signed continuity review. This source change does not activate a validator
set, a public gateway, or production recovery.

## Verification

```sh
CGO_ENABLED=0 go test ./internal/pinrotation ./cmd/payment-pin-preflight ./cmd/proof41
```

The test suite has disposable synthetic signed validator fixtures for
positive continuity and negative substitutions, signatures, stale proof,
fork and rollback checks. The local PostgreSQL integration test uses an
explicit test-only cluster, `pg_dump` then `pg_restore`; it checks all
payment tables, row/schema changes, incorrect binding, stale/conflicting
checkpoints and later receipts. It never uses a live payment database.
proof41 tests use bundled historical signed fixture data and temporary
floor directories, including restart rollback, missing/changed anchors,
and verification before durable advancement.
