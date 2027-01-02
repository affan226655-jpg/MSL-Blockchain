# MSL Payment API v1 — design and sandbox implementation

Follow-on v1.1 implementation: [automatic confirmation and signed merchant events](AUTOMATIC-PAYMENTS.md). This document describes the preceding v1 baseline.

## Architecture

A separate non-signing Go payment process in the existing MSL Blockchain
repository. It is not a replacement chain, validator or wallet. Preserve original
genesis, ledger balances/supply/history, validator signing state, network hash
and numeric chain ID 91938236. Production network metadata is planned/inactive;
this service rejects the known mainnet hash and accepts only a separate pinned
testnet configuration.

    MSL Pay Android / merchant integration
          | HTTPS via reviewed TLS reverse proxy
          v
    Payment API (private loopback Go process)
          |---- PostgreSQL (private payment records and outbox)
          v
    Existing edge41 proof pool / proof41 / independent observers
    Existing guarded edge41 submit pool / private transaction ingress
    Existing /v22 identity lookup + verified account proof
          v
    Existing Go + Rust validator chain (sole monetary authority)

Reuse [dedicated services](NODES41.md), signed proof verifier, guarded submit
and [gateway safety](GATEWAY28-READINESS.md). Do not recreate the proof/indexer
stack or access validator keys. The [merchant sandbox](BUSINESS23.md) is a
separate historical workflow; do not silently remove compatibility routes.

## Implementation boundaries

| Module | Sandbox v1 implementation | Further production work |
|---|---|---|
| Wallet auth | Expiring signed P-256 challenge, one-use nonce, wallet-scoped bearer session | Device revocation, merchant staff and scoped API tokens |
| Merchant | Unique local business ID for wallet, authenticated invoice ownership | Real KYB, staff roles and support |
| Identity | Verified /v22 alias/number lookup; fail closed if inactive | Governed on-chain registration remains separate |
| Payment | Native MSL only, payer-bound checkout QR, estimate and signed transfer forwarding | Multi-signer, EVM, escrow, fiat separately reviewed |
| Receipts | Fresh pinned signed proof on demand; receipt dedupe, durable invoice state | Continuous independent archival index ingestion/gap recovery |
| Refund | One explicit full-refund intent, record actual outgoing signed receipt | Formal approvers and audited partial refunds |
| Report | Daily/monthly gross, refunds/net, review counts | Accounting, settlement, exports |
| Events | Durable idempotent outbox, authenticated polling | Signed outbound webhooks with safe destination allowlist and retries |
| Security | Loopback, body limits, wallet/IP limits, strict signature/nonce/network/fee checks | Distributed abuse controls, monitoring, independent audit |

## Data and API

PostgreSQL contains network/pin identity, hashed bearer sessions and challenges,
merchant profiles, proof checkpoints, invoice terms, submission hashes/status,
observed receipt IDs, refund intent/receipt and event outbox. It contains no
authoritative wallet balances, wallet passwords, BIP recovery words or signing
keys. Use a separate database and least-privilege DB role per network.
Amounts are integer strings (8 decimals); gas is native MSL.

| Route | Access and contract |
|---|---|
| GET /v1/network/status | Public config/DB identity, not live availability |
| POST /v1/auth/challenge | Wallet; returns challenge, expiry, exact signed message |
| POST /v1/auth/verify | Challenge, PublicKey (base64 uncompressed P-256), Signature (hex raw r/s) |
| GET /v1/wallet/balance | Wallet; fresh verified state, nonce, native fee |
| GET /v1/identity/resolve?id=... | Authenticated; verified MSL ID or number |
| POST /v1/merchants | Wallet; Name |
| POST /v1/invoices | Merchant; Payer, Reference, Amount, TTL blocks |
| GET /v1/invoices/{id} | Merchant/payer; verified status, receipt and QR |
| POST /v1/payments/estimate | Exact payer; InvoiceID |
| POST /v1/payments/submit | Exact payer; InvoiceID, Transfer, Idempotency-Key header |
| GET /v1/payments/{id} | Merchant/payer; invoice reconciliation plus submission status |
| POST /v1/refunds/request | Merchant; InvoiceID |
| POST /v1/refunds/record | Merchant; InvoiceID, ReceiptID |
| GET /v1/reports/sales?period=YYYY-MM-DD | Merchant; observation day/month gross/refunds/net |
| GET /v1/events | Merchant-specific durable outbox polling |

POST bodies require application/json. Authenticated endpoints require
Authorization: Bearer SESSION_TOKEN. Auth domain is exact JSON array
["MSL-PAY-API/1/auth",network,wallet,challenge,expiryUnixSeconds] as returned
in message. Sign SHA-256 of those bytes using the wallet P-256 key, with raw
r/s signature. The address is p5 followed by base64url SHA-256 of the
uncompressed P-256 public key. Challenge consumption and session creation
are transactional. Session expires after 15 minutes; only its hash is stored.

## Transaction correctness and lifecycle

1. Lock the merchant profile while creating an invoice. Unique
   merchant/reference and non-overlapping payer/merchant block windows enforce
   idempotency. QR uses existing payer-bound msl24 checkout format. Amount
   must be below 25 MSL. No arbitrary server URL or signing key input.
2. Estimate from signed state. Submit validates exact payer, merchant,
   amount, fee, nonce, network, native wallet signature, expiry, balance
   and adaptive validity window (when supported). Mixed/privileged packets
   are rejected; the chain independently handles final admission.
3. Reconcile direct deposits first. Atomically reserve one submission per
   invoice with immutable packet hash and payer/idempotency key before I/O.
4. Forward once to existing submit gate. HTTP 202 is broadcast, never boolean
   payment success. Timeout/crash/ambiguous delivery is confirmation_unknown.
   No automatic retry or new idempotency key replay.
5. The native receipt ID is SHA-256 of the canonical plain Transfer struct,
   matching the chain. Record unique signed receipt IDs. Automatic
   confirmation requires exact reserved receipt ID, payer, merchant, amount
   and block window. Unsolicited, partial or additional deposits go to
   review (not fulfillment). No inferred payment from balance changes.
   Retain observed receipts when recent history prunes; stale/rollback/wrong
   network/pin or conflicting state stops updates. Expired without proof
   remains expired_unconfirmed.
6. Refund: one explicit full-refund review only for confirmed invoice.
   Merchant uses existing device wallet to sign to original payer (native
   fee separate). Record explicitly selected actual signed receipt. No
   automatic signing, partial refund, or automatic retry during uncertainty.
7. Merchant reports are UTC observation dates, not chain transaction dates,
   fiat settlement or production accounting authority.

## Recovery, events and scale

Submission reservations and unique receipts are durable. Invoice state and
outbox event insertion use one database transaction; event IDs dedupe safely.
Sandbox v1 provides authenticated event polling, no outbound communication.
Future outbound webhook registration must validate an explicitly approved
HTTPS origin, reject private/metadata IP destinations at every attempt,
disable redirects, use secret-managed HMAC-SHA256 with timestamp/event ID,
bounded exponential retries, dead-letter queue and manual replay.

Never cache stale proofs as current or treat an index as consensus. Reuse the
existing proof and edge pools, then add continuous checkpoint-verified
archival ingestion, durable queue and bounded read cache. Isolate validators,
observer/read replicas and submit pool. Public gateway remains offline.
Production requires authorized hosts, coordinated same-chain upgrade,
independent security audit, transactional multi-device operations and
release custody; QA results never authorize real payment deployment.

## Build and isolated verification

Run from repository root:
    go test ./cmd/paymentapi
    go build -o paymentapi ./cmd/paymentapi

Use cmd/paymentapi/config.example.json with independently verified testnet
network and validator pin, local proof/submit/identity origins, and a separate
PostgreSQL URL in MSL_PAYMENT_DATABASE_URL (secret-managed, never commit).
The service binds loopback, not the public internet. Initialize an empty
dedicated QA database and set MSL_PAYMENT_QA_DSN and MSL_PAYMENT_QA_CORE for
the opt-in integration test. The test generates fresh disposable validator
homes and P-256 keys. It must not use a real wallet or existing chain home.

### Recorded integration verification (January 2, 2027 UTC)

The real PostgreSQL 17.12 instance and a distinct eight-validator /
one-observer lab network ran on one QA machine. The integration test
created fresh P-256 test wallets, verified and rejected replayed auth
challenges, checked wallet-scoped access and the wrong validator pin,
created a merchant profile and payer-bound invoice, verified invoice
reference idempotency and overlapping payer rejection, estimated native
fee, signed and forwarded a one-MSL transfer to the actual chain once,
matched the canonical signed receipt, requested one full refund, recorded
the matching real signed outgoing receipt, and checked gross/refund/net
report values and outbox events. An unsolicited direct chain deposit
without an API submission reservation remained review-only. Both
protocol and integration tests passed. The existing network, mainnet
state, production keys and public gateway were not touched.
