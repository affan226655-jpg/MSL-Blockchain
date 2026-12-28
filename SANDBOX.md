# 8.1 · India to UAE sandbox

This is an isolated simulation with fictional test rates. It has no external bank API, live FX feed, KYC, customer account, fiat custody, cash settlement or redemption function. No bank or mainnet credentials are needed. The receipt represents a local database event only. Never submit a real payment. The offline HTML demonstrates quotes alongside a captured receipt.

## Run on Linux amd64

Use a fresh private extraction. Install the prerequisites in QUICKSTART.md and Node 24. Run the checksum check before adding dependencies. This is local verification, not an external audit.

    chmod +x msl testnet/*.sh testnet/cometbft
    bash testnet/preflight81.sh sandbox
    (cd wallet5 && npm ci)
    NODE_PATH="$PWD/wallet5/node_modules" MSL_RECEIPT="$PWD/demo-receipt.json" node testnet/wallet-check.cjs

The test creates ephemeral wallet accounts and a disposable five-process node lab under /tmp. It checks two signed payments and records a simulated payout for the first one. The receipt is an untrusted export. Lab keys are disposable. Never reuse them. Stop other labs occupying the same ports first.

## Manual operator flow

Start a fresh demo per QUICKSTART.md. Use your two portable test accounts. Independently check the local network and validator pin. Create the quote before sending. Replace all uppercase placeholders. Use the same private state directory on all calls. The destination is a test wallet on this network.

    ./msl sandbox81 PRIVATE_DIR quote NETWORK PIN SENDER RECEIVER 100000000 31003 31043
    ./msl sandbox81 PRIVATE_DIR check ORDER_ID 31003 31043
    ./msl sandbox81 PRIVATE_DIR receipt ORDER_ID

Send exactly 1 test MSL from SENDER to RECEIVER after creating the quote. The network fee is separate. Wait several blocks and run check again before ten minutes elapse. Check triggers verification and local settlement. Receipt only reads stored state. Amounts are 1–24 test MSL, in base units, with at most four decimal places. Each unit of test MSL represents 100 fictional INR. A simulated 1 percent charge rounds up to paise. The remainder converts at 25 test INR per test AED, rounded down to fils. The actual on-chain transfer and network fee are never refunded automatically.

The adapter verifies fresh CometBFT commits and account proofs against the supplied trust anchors on two distinct loopback ports, then compares the payment records. These nodes share a host. Only recent history is available. Matching uses network, sender, receiver, amount and a height floor. There is no on-chain order memo. Do not use overlapping orders with the same details outside the replay test. Any matching payment can satisfy one such order. A single bbolt transaction persists the receipt and marks the transfer used. Resetting or copying the database loses the single-store guarantee. Expiry uses the host clock at verification. This is unsuitable for real settlement.

## Activity classifier and readiness

Run ./msl model81 report to replay deterministic logistic regression training and evaluation. The economic dashboard at /economy shows the separate advisory score after ten observations. Features are reciprocal-payment rate, top sender share and their interaction. Both training and holdout data are synthetic generated feature vectors. The score is not a calibrated fraud probability. It cannot move funds, block payments or change consensus. For the local holdout at 0.65 the model flagged 85 negative examples and missed 233 positive examples. Real transaction evaluation, independent review and human escalation would be needed before operational use.

The sandbox preflight checks bundled files and runs the model report. It refuses a mainnet target. It does not restrict other binaries, create deployment infrastructure or represent a security audit.
