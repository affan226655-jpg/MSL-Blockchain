# Existing MSL Pay testnet gateway readiness

This is a connector-source safety update, not a new chain, APK, or live
deployment. Keep the published testnet network and validator fingerprint
unchanged. The public origin remains
https://msl-pay-testnet-28.resilientdot128.chatgpt.site.

## Read-only diagnostic
Build the Go program from the existing repository:
```sh
go build -o relay28 ./cmd/relay28
./relay28 --check
```
The check does not open sponsor keys, the relay credential, or the claim
database, sign or send a payment, or create a chain. It tests signed proof
freshness and the pinned identity separately at local ports 38183, 38143,
and 38103. It also checks the public HTTPS status and, when the gateway
reports live, independently verifies a public test-address proof. Exit 2
means not ready; a status-only response is not a live-payment test.

The connector now independently verifies proofs on each candidate node,
derives the account display from a signed proof, rejects alias mappings
that do not match the signed profile, and requires a fresh pinned proof
at the actual submit node before forwarding signed transactions.
Risk estimates are still advisory and not signed. The app continues to
verify proof and history independently.

## Verified on January 2, 2027
The public HTTPS status endpoint responded, reporting the expected network
and validator pin, but live=false and last reported block 311. The public
proof endpoint returned HTTP 503 ("Testnet relay offline"). All three
local node proof checks failed. Four Go connector tests passed, including
the unverified-node forwarding rejection and offline readiness test.
This does not establish positive live public payment behavior.

To restore without resetting the chain, connect an authorized host with
the existing testnet genesis, node databases and validator signing state
plus the existing protected relay deployment directory. Retain the
previous claims database; never paste credentials in chat or commit them.
Coordinate the verified chain software upgrade and any separately approved
governance activation first. Start the existing pinned nodes, verify
their signed state and then reconnect the existing HTTPS relay. Run the
diagnostic and end-to-end disposable-wallet QA after authorization and
before enabling further merchant flows. Never substitute mainnet, invent
a replacement genesis, or weaken the pin merely to make the check pass.
