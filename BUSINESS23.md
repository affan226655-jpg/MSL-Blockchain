# MSL Pay 23.0 • merchant sandbox

This optional Go observer service reads the existing validator-signed MSL state. The Rust transfer engine and consensus rules are unchanged. Keep the existing network ID and validator pin. No genesis, validator credentials, real currency, external identity service or bank access is needed to install the software. A running verified test network is required for the HTTP API.

A buyer pays an invoice-specific address owned by the merchant. Settlement here means a confirmed direct payment posted to sales. A review hold changes the books only. The gateway cannot freeze or spend the merchant's coins. A separately signed wallet transfer is required for every refund.

## Check the build

Run `make test` and `go vet ./...` with the toolchain in the main README. For the end-to-end drill run `bash testnet/business23.sh` from a clean checkout after building msl and installing testnet/cometbft. It needs Node, Go, the Rust archive and free local ports 37100–37183. It copies tracked files to a temporary directory, creates disposable validators and wallets, patches pins in that copy, and cleans up. Do not run the JS helper directly. It never needs access to a real validator home.

## Provision one merchant

1. Use the registration and validator quorum review in [PAY15.md](PAY15.md). Put private test directories outside source control. Use umask 077. Choose new paths for all generated files.
2. On an isolated test machine set distinct randomly generated secrets of at least 16 characters in MSL23_MASTER, MSL23_S0, MSL23_S1, MSL23_S2 and MSL23_SIM for setup only. Never put them in shell history, URLs, logs or the observer environment. Run `./msl business23 OFFLINE setup MERCHANT_ADDRESS 102`. Replace placeholders with actual paths and values.
3. Back up master.v23 and manifest.v23 together in independent encrypted storage. Store each S0.v23, S1.v23 and S2.v23 with a different approver, keep passwords separately, and isolate sim.v23. This is a trusted test dealer. Threshold BLS provides 2-of-3 authorization for refund decisions. The P-256 transaction itself has one wallet signer. Anyone with the seed can bypass the workflow. This is not distributed key generation, MPC custody or HSM enforcement.
4. Copy only the public manifest to the observer and check its integrity over an independent channel. Run `./msl business23 BOOK init MANIFEST_FILE`. BOOK is a new 0700 directory separate from the node home. Never initialize two books from one manifest. Back up the merchant records after changes.
5. After manual sandbox business review, use `./msl business23 BOOK review HEX_DIGEST` with the lowercase 64-character digest of a private review record. Use `review hold` to suspend. Do not submit identity documents. Both the local review and on-chain verified status are required for checkout. This is a test gate, not regulated KYB.
6. Run `./msl business23 BOOK rotate checkout` in a protected terminal, then issue read, cases and refund tokens separately. Each rotation invalidates its predecessor. Store the one-time output in a secret manager. Revoke with `./msl business23 BOOK revoke SCOPE`.
7. Set MSL23_DIR to the absolute BOOK path on one observer process only. Keep its wallet HTTP API on loopback. Leave the variable unset elsewhere. There is no public endpoint or automatic tunnel. Block external proxy access. The worker attempts reconciliation every five seconds. HTTP actions also refresh state. Missing, stale or conflicting proofs stop processing.

## Local backend API

Use POST with a JSON body and an Authorization header containing Bearer followed by the scoped token. Calls must originate from IPv4 loopback without a browser Origin. Limit requests to 8192 bytes. All monetary amounts are strings of integer base units. Native MSL uses eight decimals. TTL counts blocks on the selected ledger.

| Path | Token | Body or purpose |
| --- | --- | --- |
| /v23/create | checkout | {"ID":"checkout_001","Payer":"BUYER_ADDRESS","Amount":"100000000","Asset":"MSL","TTL":100} |
| /v23/order | read | {"ID":"checkout_001"} |
| /v23/report | read | {"Asset":"MSL"} |
| /v23/proof | read | {} returns a sensitive native audit bundle |
| /v23/dispute | cases | {"ID":"checkout_001","Reason":"HEX_DIGEST"} |
| /v23/approve | refund | {"ID":"checkout_001","Parts":["BASE64_SHARE_1","BASE64_SHARE_2"]} |

Retry checkout with identical terms. A reused ID with changed terms fails. Pay the returned Address through a normal signed transfer on the selected network. Never credit the order on a screenshot, a client-supplied transaction ID or an HTTP submission acknowledgement. Require settled and independently match payer, asset, total, merchant and order before fulfillment. Apply your own unique fulfillment constraint.

The observer records paired debit and credit entries in a locked, atomically replaced file. It tracks incoming payments, outstanding amounts, unmatched senders, sales, full refunds and native refund fee funding. Partial payments accumulate until expiry. Extra payments remain in review or overpaid status. If extra money arrives after a sale, only the excess remains pending. Late payments, unrecognized senders, unexpected spending, six or more deposits and totals at or above 1,000 whole units trigger review. These are rules, not fraud guarantees. An invoice supports a single full refund to the original payer. Partial refunds, repeated claims and unmatched deposits need manual reconciliation. No automatic withdrawals, currency conversion or estimated fiat value.

## Offline recovery and refunds

* Use `./msl business23 BOOK challenge ORDER_ID > challenge.json` after opening a dispute. Each approver checks all fields against an independent order record. Each runs `./msl business23 APPROVER_DIR sign S0 challenge.json part.json` with their own share name and matching MSL23_S0 variable, substituting S1 or S2 as needed. Submit the two resulting JSON strings to approve. Approval binds the network, case, merchant, order, asset, source, destination, amount and initial height.
* After refund_authorized, confirm the destination and value independently in the wallet. With MSL23_MASTER and a separate MSL23_WALLET password, run `./msl business23 OFFLINE export INDEX child.v23` and restore the encrypted JSON in Wallet 5. Verify its address. This custom P-256 hierarchy uses network and merchant separated HKDF derivation. It is not BIP32. Index 0 is warm, 1 cold, 2 onward are invoice slots. If needed, fund native fees from index 0 separately. Send the precise authorized amount from the receiving address. Only a subsequent matching outgoing receipt updates refunded.
* `./msl business23 BOOK tier ADDRESS=warm` labels a watched address. Hot slots are eligible for new orders. Warm and cold slots are reserved, and cold labels cannot be downgraded by this command. Labels do not physically isolate keys. This sandbox uses one master. Production tiers require independent key custody.
* With MSL23_BACKUP set to an independent strong secret, run `./msl business23 BOOK backup NEW_FILE`. Preserve the printed manifest hash independently. Run `./msl business23 NEW_BOOK restore NEW_FILE MANIFEST_HASH` on another machine. AES-GCM and scrypt protect the book backup. Keep the offline keys and their recovery material separately. The local operational book contains confidential plaintext and requires encrypted host storage. Restore clears tokens and review, blocks new addresses to prevent reuse and permits tracking existing orders. Reconcile outstanding receipts, re-review, then issue fresh tokens. Use a new independent pool for new checkout.
* Native history retains 1,000 transfers. A detected gap stops the cursor. Replay overlapping signed records in ascending order using `./msl business23 BOOK replay PROOF_FILE`. Without covering records, do not infer missing payments from balances. Rehearse recovery and keep checkpoint copies. The book is a single-merchant sandbox file with growing history, unsuitable for high-volume production.

## Audit and additional test assets

Run `./msl business23 BOOK audit MSL` privately. Keep the manifest and nativeJournalHash commitments independently at the same checkpoint. Save the proof response losslessly and use `./msl business23 PROOF_FILE verify MANIFEST_HASH NATIVE_JOURNAL_HASH MIN_HEIGHT`. This verifies the pinned MSL snapshot, recomputes watched balances and checks recorded journal liabilities against per-order totals. It does not prove key ownership, tier isolation, solvency, or completeness of undisclosed liabilities. The report compares gross watched balances and outstanding recorded claims for one asset only. Keep snapshots private.

* SIM-USD uses six decimals and an isolated signed simulation ledger. Supply Merchant, Parent (previous report root, initially empty), Height (next integer) and Payments. Each payment has a unique 64-digit lowercase hexadecimal ID, Height, From, To, Amount and Fee "0". Sign using `./msl business23 OFFLINE sim-sign block.json signed.v23` with MSL23_SIM. Apply using `./msl business23 BOOK import signed.v23`. The issuer controls simulated external credits. No real stablecoins exist on this ledger.
* LOCAL-USD reads a locally operated EVM sandbox at chain ID 31337. Supply a JSON config with Port, Genesis (block zero hash), Contract and Addresses (1–32 unique fresh merchant-controlled EVM addresses). Use lowercase 0x hex. Run `./msl business23 BOOK evm-init config.json`. A trusted local JSON-RPC node must support finalized blocks, eth_getLogs and eth_call for a conventional six-decimal ERC-20. The first sync establishes balances. The adapter checks the previous finalized hash, contract, log positions, topics and balance changes. A mismatch pauses the adapter. It trusts the local RPC, has no independent EVM consensus verification and submits no transactions. Use an external test wallet for hold and refund operations. This adapter was tested with an RPC fixture. Never use live tokens.
