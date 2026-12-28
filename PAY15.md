# MSL Pay sandbox · protocol 15, gateway 16 and security 21

See the [21.1 upgrade guide](STABILITY211.md) before integrating the gateway.

This is a coordinated node software upgrade. It has no bank connection, fiat payout or production approval. Use test MSL only. Existing v14 history can be read unchanged because absent payment fields are omitted. New actions require this exact private testnet.

| Setting | Value |
|---|---|
| Network | `3ce99676abf7e64307dfd414378bc669ed0e4161b44a0197b89404a7f57533d7` |
| Validator pin | `721e14a06c5a9ab3524e26be974b87a3b0c3c990e1a933f209baacf48ffa9c5d` |
| Last cold backup | Height 133, before these changes |
| Unit | 100000000 base units per test MSL |

Build with the v14 toolchain in the README. Run these tests without any private files.

    make
    go test -count=1 -v -run 'Test(Payments15|Mandate15|P5EscrowTimeout15|EightPeerSubmit16|Gateway16|Risk21)' .
    go vet ./...

The peer test uses eight local HTTP committee handlers and a simulated broadcast acknowledgement. The other tests exercise ABCI finalization, account balances, custody, recovery and failure cases. A live consensus proof still needs verification on the restored network.

## Deployment boundary

Keep validators stopped until all eight homes, signer locks, latest height and the independent network pin have been checked. Fence every earlier signer before restoring. Do not run a second copy, generate genesis or restore a stale signer. Upgrade all validators and observers together before accepting actions. Keep v14 peer admission and TLS protection. An older binary cannot replay Pay blocks. Retain historical evidence solely as regression data. The archived v11 tools and demo launchers target a different genesis.

Configure one merchant per gateway process on its private wallet API. Keep the API behind a private TLS reverse proxy. Expose only the listed merchant paths to the merchant backend. Do not proxy node administration, peer routes, or raw submission to customers.

* Set MSL16_MERCHANT to the merchant wallet address and MSL16_TOKEN to an independently random 32-byte secret encoded as hex. Missing configuration disables the API.
* For dispatch set MSL21_HOOK to a fixed operator-controlled HTTPS URL and MSL21_SECRET to a separate random secret. Local tests allow HTTP on 127.0.0.1 only. No request can select a webhook destination.
* Use Authorization with Bearer and the token, Content-Type application/json for submissions, and Idempotency-Key equal to the signed ID. Never put a bearer token or private key in a payment link.
* The token scopes gateway access. Consensus independently checks signed actions even through the native node endpoint. Every committee must reach quorum. Merchant approval, freeze and unfreeze also need two-thirds plus one hybrid admin votes. A freeze affects Pay operations only. It does not seize ordinary wallet balances.

## Create and pay an order

1. Read GET /v1/merchants for the current height and fee. Use the node account endpoint for the signing account nonce. Register with a signed register action, then have the validators review a signed verify action. Use a fresh opaque ID and a future Expiry for each administrative action, with Amount zero and empty Payer. Merchant registration is pending until approved. External identity checks remain the operator's responsibility.
2. Save an action like this using real test addresses and future block heights. Legacy IDs use 8–64 ASCII letters, digits, underscores or hyphens. For rolling storage use nextOrderId and sign CloseAt. No personal data. Terms and addresses are visible to ledger readers.

```json
{"Kind":"create","Terms":{"Merchant":"MERCHANT_ADDRESS","Payer":"CUSTOMER_ADDRESS","ID":"order_00001","Amount":100000000,"Expiry":300,"HoldUntil":0,"Sponsor":true,"Split":null}}
```

3. On a trusted client run `./msl pay-bytes15 action.json P5_ADDRESS NONCE FEE`. Review all terms locally. Decode the returned message from base64 and sign its raw bytes with P-256 and SHA-256. Set item.Transfer.Ed to the uncompressed 65-byte public key in base64 and item.Transfer.signature to 64 bytes of fixed-width r followed by s in hex. Send only the completed item. The signing domain binds every field other than admin votes. For administrative review each operator independently checks the item and runs `./msl pay-review15 item.json EPOCH /private/path/operator.key` locally. Collect the resulting distinct ballots into item.Pay.Votes. Do not change the signed transfer.
4. Submit the signed merchant item to POST /v1/orders. HTTP 202 only acknowledges queueing. Poll GET /v1/orders?id=order_00001. Check the exact merchant, payer, amount and order terms. On retry read the order first. Duplicate signed submissions are rejected and cannot pay twice.
5. The payer signs a pay action with identical Terms, including null versus empty Split. Submit it through POST /v1/payments. Payment links and PNG QR codes contain an msl://pay URI with network, merchant, order ID and a terms hash. A compatible client must resolve and review it before signing. The legacy wallet scanner has no checkout handler for this URI.
6. Require settled status. Fetch GET /v1/payments/verify?id=ID&amount=UNITS&receipt=RECEIPT and save the response as proof.json. HTTP 503 means no matching signed state is available yet. Verify independently using `./msl pay-proof15 proof.json MERCHANT ID PAYER UNITS RECEIPT MIN_HEIGHT`. Require a fresh independently trusted minimum height, track the highest accepted height and deduplicate fulfillment by merchant and order ID. A historical proof cannot rule out later refunds. Proofs contain the entire public test state. Do not publish them to customers.

## API and settlement rules

| Endpoint under /v1 | Action |
|---|---|
| POST merchants | register, verify, freeze, unfreeze |
| POST orders | create or expire |
| POST payments | pay, release or charge |
| POST refunds | refund the full settled amount once |
| POST mandates | mandate or revoke |
| GET mandates?id=ID | Remaining charge count and next block |
| GET orders, payments, settlements or refunds with ?id=ID | Current order state and receipt |
| GET payment-links or qr with ?id=ID | URI or PNG for an open order |
| GET risk | Merchant concentration and refund review signals |
| POST webhooks?id=ID | Explicit dispatch for a terminal state with Idempotency-Key equal to its receipt |

* Nonzero HoldUntil must exceed Expiry. Pay before Expiry. The payer releases escrow before HoldUntil. At or after timeout either party signs expire to return funds. The merchant may cancel an unpaid order early. Anyone submitting a signed action must use the correct account nonce.
* Split is a map of up to eight other verified merchant addresses to integer amounts. The merchant receives the positive remainder. A full refund debits the merchant, including the distributed amount. Insufficient funds reject the refund atomically. No partial refund or automatic clawback.
* Sponsor reserves one additional payment fee when the order is created. If the fee changes, cancel the open order and recreate with a new ID. Release and cancellation require their own fees.
* For mandate the payer sets a per-charge Amount cap, Expiry, Interval in blocks and Count from 1 to 120. For charge the merchant uses a separate open order and supplies Mandate equal to that approval ID. No splits, sponsorship or escrow on delegated charges. Merchant initiates each charge and pays its fee. Revoke uses original mandate Terms. No background scheduler.
* Pay rejects pending or guardian-protected debits and amounts of 25 MSL or more. The existing daily limit applies. The sandbox caps active orders at 8192, mandates at 1024 and merchants at 1024. Sequential orders archive automatically at their signed CloseAt deadline. IDs cannot be reused. Payment history is in the payment book, separate from legacy transfers.
* Verify the hexadecimal HMAC-SHA256 in MSL-Signature over MSL-Time, a dot and the raw request body. Reject stale timestamps and repeated event IDs. Verify settlement separately before fulfillment. For automatic retries set MSL21_AUTO=yes on a single designated node. Risk uses the existing synthetic classifier and a refund threshold for review only. This model has no real merchant validation. The gateway inherits v14 traffic controls and read-only mode. Independent review, hardware attestation, live attack-resilience measurements and production operations remain outside this sandbox.
