# MSL Pay 21.1 · sandbox deployment and recovery

Upgrade the existing private testnet from the pre-payment height 133 backup only after checking signer locks and confirming that all former signers are fenced. No change to the network ID, validator pin, genesis or signing keys. Install the same binary on every node before allowing payment actions. The event counters and archive commitment change consensus state when payments execute. Do not mix binaries or replay a different payment history with these rules.

## Restart and client behavior

Poll authenticated GET /v1/ready before submitting signed actions. A ready node has committed locally since startup, is within one block of the matching Comet RPC head, has a commit less than 20 seconds old and reports no catch-up or read-only condition. Readiness does not guarantee a quorum for the next block.

A payment submission waits up to four seconds for readiness before validation. HTTP 503 with node_not_ready and Retry-After 2 means the gateway stopped before broadcast. Wait for readiness and recheck fee, nonce, deadline and order status. On connection loss or ambiguous RPC failure, check committed status before deciding whether to retry. HTTP 202 still means queued. Never fulfill from queue acknowledgements.

## Payment proof compatibility

GET /v1/payments/verify now returns a JSON envelope with format msl-proof-21.1 and payload containing the original proof in base64. Store the envelope as received. JavaScript clients may parse and serialize the envelope. Do not parse and reserialize the decoded payload, which contains integers above the safe JavaScript range. The pay-proof15 command accepts either the envelope or the original raw record and still checks the validator pin, signatures, receipt and minimum height. Legacy clients can request &format=raw and must preserve the response bytes. Save proofs before the closing block.

## Order storage

Legacy order IDs retain their previous terms and stay in active state. The global capacity is 8,192 active records, including legacy records. For reusable capacity, use the exact nextOrderId from GET /v1/merchants. The new namespace starts at s21.1 for each merchant and advances only on successful creation. Serialize order creation per merchant. After a conflict, compare the existing terms before allocating another ID.

Example terms for an order created near height 133

```json
{"Merchant":"MERCHANT_ADDRESS","Payer":"PAYER_ADDRESS","ID":"s21.1","Amount":100000000,"Expiry":300,"HoldUntil":400,"Sponsor":true,"Split":null,"CloseAt":900}
```

CloseAt is a block height, at least 64 blocks after both Expiry and HoldUntil and at most 1,000,000 blocks after creation. Display it before signing. Only new sequential orders support CloseAt. A refund must commit strictly before CloseAt. At CloseAt, remaining open or held orders cancel automatically and unused sponsorship or escrow returns to its original funding account. Settled orders become final and nonrefundable. The ledger folds closed records into a deterministic commitment and prevents ID reuse. The local archive is for lookup, not an independent payment proof.

GET /v1/orders?id=s21.1 returns archived=true after closing where local history exists. Verification returns 410 after closing. Merchant risk statistics summarize currently retained orders. Disk use grows with history. Monitor disk capacity and keep a stopped full RocksDB backup together with the webhook cursor. A state-only snapshot retains consensus state but does not repopulate historical records, webhook bodies or delivery acknowledgements. Restore the matching full database or replay from the corresponding earlier history if these are missing.

## Automatic webhook delivery

Configure the merchant, API token, fixed destination and separate webhook secret from PAY15.md. Set MSL21_AUTO=yes on exactly one designated sender. Automatic dispatch is off by default. Enabling it starts at the earliest unacknowledged event for that merchant and destination. A destination change creates a new cursor and can replay history. The manual POST endpoint remains independent.

Every settlement, refund and cancellation is written atomically with the state in RocksDB. Delivery follows event order. An HTTP 2xx response advances the durable cursor. A failure retries after 2, 4, 8 seconds and so on up to 300 seconds between attempts. A failing destination holds later events. Inspect the hooks-*.json cursor in the private node home for Ack, Attempts and Next (Unix seconds). Keep this file with the corresponding database. A receiver must authenticate the raw body and timestamp, deduplicate the event receipt even after restart, and reconcile the current order before fulfillment. A crash after HTTP success and before cursor persistence can redeliver an event.

## Regression checks

    make test
    go test -count=1 -v -run '211$' .
    go vet ./...
    go test ./sdk13

The rolling-storage fixture seeds 4,096 active rows, creates the next order through ABCI, closes all 4,097 records and checks recovery of capacity and replay rejection. This is a storage regression test, not a throughput benchmark. Physical HSM and cross-country infrastructure are separate deployment checks.
