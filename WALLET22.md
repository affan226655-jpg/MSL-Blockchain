# Governed wallet identity and P2P on the unified MSL chain

This source change is opt-in; it is not a deployment or a genesis migration.
The legacy v15 network retains its existing behavior. Other unified
networks retain the existing disabled wallet22 behavior unless an existing
PoES quorum-approved policy explicitly includes `Wallet22: true`.
The flag is omitted from serialized policies when false, preserving the
old canonical state/signing representation. Once enabled it cannot
be removed by a subsequent policy proposal, avoiding stranded identities.

The new path enables only basic MSL ID/unique-number registration and
person-to-person payments, plus resolve/risk reads. The existing
signature, nonce, native fee, expiry, committee certificate, balance,
emergency, and duplicate-name checks remain enforced. Other legacy
wallet22 actions and the legacy quote endpoint remain disabled on these
networks. MSL Pay still must verify signed state for recipient resolution
and confirmed balance/history.

Operators must review and coordinate the upgrade of every consensus
validator, confirm matching software and signed state, preserve their
existing genesis/database/validator signing state, then separately
approve any activation using the current on-chain governance rules.
Do not reuse the disposable QA proposal or credentials on any other chain.
This change does not activate the public wallet gateway, publish an APK,
or imply that all payment, merchant, or mainnet functions are ready.

## Verification
`TestWallet22GovernedOptIn` covers rejection before governance activation,
signed scheduled opt-in, original network identity, basic identity/payment,
duplicate name rejection, legacy-only action isolation, and resolve access.
The regression run also covers legacy P2P, time-dependent and recovery
actions, old routes, PoES policy/ledger/evidence/risk/exit/migration,
proof envelope and genesis clock tests. No production data was modified.

### Local end-to-end rehearsal (MSL Pay 64.6)
On a disposable 8-validator/1-observer network, the original binary funded
two freshly generated BIP-39 wallets (100 test MSL each) but could not
register an identity. The patched core resumed the same genesis, database
and validator pin; signed governance activated at block 320 and persisted
across a restart. Original balances were verified using signed proof.
Using the unchanged 64.6 APK's extracted wallet assets and its actual
WASM proof verifier, two further fresh BIP wallets were funded, registered
unique names/numbers, and completed 0.50 MSL by name (block 410), 0.25
by number (416), and 1.00 by QR (422). Both sides' proofs, native fees,
duplicate alias/faucet/replay rejection, repeat approval, tampered alias
proof rejection, interrupted connection, receipt from a second validator,
and BIP recovery of the registered identity passed. The browser transport
was linked to local Go/Rust nodes using a QA-only loopback relay. Native
Android UI and the public production gateway were not part of this test.
No real funds, production credentials, or production state were used.
