# MSL automatic payment confirmation — sandbox v1.1

The existing Go/PostgreSQL Payment API v1, original chain and Android package
are upgraded in place. This is a testnet-only service, not a new genesis,
validator or mainnet activation. All signatures still originate in the wallet.

## Runtime topology

    Wallet (explicit approval and local signature)
       -> existing Payment API /payments/submit or /refunds/submit
       -> existing guarded submission gateway -> existing validators
       -> existing observers / proof41 / edge41 proof pool
       -> durable payment reconciliation worker -> PostgreSQL outbox
       -> cache-only API status / authenticated event inbox / signed webhook

The service's worker runs only while the authorized backend is running.
There is no separate Dot scheduled run, public deployment or automatic
transaction rebroadcast. The standalone scan/observer stack remains the
archival indexer. The new payment-specific index uses fresh independently
validated account proofs, batched once per merchant; it does not pretend
to be a complete archival history reader or reconstruct missing receipts.
For archive ingestion / failover use the existing NODES41.md and SCAN40.md
topology with verified original node state.

## Durable automatic confirmation

Invoice creation and signed submission reservation enqueue a durable
reconcile job in the same SQL transaction. Workers claim bounded leases
using PostgreSQL SKIP LOCKED; expired leases recover after process restart.
The worker fetches a fresh network/pin-verified proof for each merchant
in the batch, checks monotonic checkpoints, and reconciles only actual
signed receipt IDs. The reserved canonical transaction ID, exact payer,
recipient, amount and block window must all match; unsolicited, partial
and excess deposits require review. A confirmed receipt and outbox event
commit atomically. No balance-change inference or HTTP success-as-payment.
If the proof is unavailable/stale/conflicting, keep pending/previously
verified status and apply bounded backoff. No automatic resend. A late
or missing receipt after the invoice window is expired_unconfirmed,
not proof of transaction failure.

GET /v1/invoices/{id}/status and /v1/payments/{id}/status only query the
durable SQL record; they never call a node. They expose last_verified_height,
verified_root, checked_at, stale and sync_status, in addition to the original
invoice and submission fields. When stale, QR/link is suppressed. Manual
GET /v1/invoices/{id} retains fresh proof reconciliation. The mobile wallet
must independently verify the actual receipt before showing Paid. A
confirmed signed-state receipt is a chain confirmation, not fiat settlement
or real-goods fulfillment approval.

## Automatic refund confirmation

POST /v1/refunds/request is the only way to create a one-time full refund
review, referencing the confirmed original invoice. Merchant explicitly
reviews, authenticates and signs on-device. POST /v1/refunds/submit
accepts InvoiceID, plain native signed Transfer, and Idempotency-Key.
A durable reservation is committed before the one allowed forwarding
attempt. Shared payment/refund receipt reservations prevent reusing the
same canonical transfer for separate intents. The worker matches the
exact reserved outgoing receipt, original payer and amount after the
refund start height, then records the refund and event automatically.
A manual compatibility /refunds/record call cannot attach a different
receipt from the reserved refund transaction. Refund gas stays native
MSL; the worker does not create signatures or sweep funds.

## Signed merchant delivery

Existing outbox remains the event source. The authenticated event inbox
works without any third-party network. Webhook delivery is disabled by
default. It requires an operator's private approved endpoint config
(MSL_PAYMENT_WEBHOOK_CONFIG, restricted file), a distinct 32-byte random
secret per endpoint supplied via a private environment variable, and
authenticated merchant consent through POST /v1/webhooks/configure.
GET /v1/webhooks/status reports the merchant's approved endpoints and
delivery status. No arbitrary merchant-supplied URL.

Only approved canonical HTTPS origins and paths are accepted. Reject
IP addresses, private/link-local/reserved/metadata destinations, mixed
DNS answers and redirects. Dial only validated public IPs with the
approved TLS hostname. Each event has a stable ID, UTC timestamp and
HMAC-SHA256 signature over:

    MSL-WEBHOOK/v1\n<unix timestamp>\n<event ID>\n<raw body>

Headers MSL-Signature, MSL-Timestamp, MSL-Event-ID and Idempotency-Key let
receivers verify the signature, freshness and deduplicate event IDs.
Delivery is at-least-once, not exactly-once. Durable leases, limited
retries and dead letters prevent unbounded repetition; disable/re-enable
does not backfill old events. No secrets are stored in source control.
No real callback endpoint was configured or contacted in QA. Global
mobile push requires a separate authorized notification provider;
foreground event/status polling is available through the wallet.

## Android API integration boundary

Only exact HTTPS WebView origin https://wallet.msl.invalid is permitted
for browser CORS with Authorization, Content-Type and Idempotency-Key;
no credential cookies, no wildcard origin. The app must explicitly set
an independently verified testnet API endpoint, match network and
validator fingerprints, and sign a canonical expiring challenge using its
local key. API tokens stay in memory. Existing direct wallet and local
merchant modes remain separate; API checkout QR does not carry a bearer
token or arbitrary server origin. An API checkout does not fall back to
direct chain submission on network failure.

## Verification

The existing API tests now cover automatic payment/refund confirmation
against real PostgreSQL 17.12 and an actual disposable eight-validator /
observer chain, with no fresh GET reconciliation triggering payment
completion. A deliberately expired worker lease recovered after API
restart; simulated proof transport failure left the invoice pending,
then the worker confirmed it after recovery. Cached status made no
proof calls. Wrong validator pin, duplicate submission, unsolicited
deposit review, Android-origin policy, signed auth, reporting and outbox
passed. Webhook tests cover HMAC, SSRF/redirect rejection, private
allowlisting/merchant consent, PostgreSQL leasing, stale-lease rejection,
bounded retries/dead letter, disabling and automatic discovery/delivery
to a mock endpoint. Public testnet and real funds were untouched.

### Combined MSL Pay verification

The updated wallet browser entry point used its actual local BIP wallet
signature and exact prior APK WASM proof verifier. Separate disposable
sponsor validators funded two ordinary BIP wallets. The app authenticated
against the real Go/PostgreSQL API, created a server invoice, decoded its
payer-bound API QR, explicitly authorized and signed a one-MSL payment,
and automatically showed Paid only after independent signed proof.
A full refund was then explicitly signed through the API and the app
automatically showed Refunded. The test observed exactly one API payment
and one API refund submission, no direct-chain fallback, no manual
confirmation, no real funds and no public network. Native device install
and push-provider delivery are not established by this browser test.
