# MSL 8 · Rules and assumptions

## Supply, allocations and release

A fresh charter creates 100 crore test MSL, each with eight decimal places. No issuance operation exists. The first 5 crore come from the public allocation and are divided among genesis accounts for lab funding. This concentrates the test balances and is unsuitable as a public launch distribution. Remaining balances in crore are validator 35, community 15, ecosystem 10, liquidity 10, treasury 10, founder and team 5, security 5 and emergency 5. Development and future validator funds begin empty. Account balances are a supply proxy, including disposable addresses. They do not measure available market liquidity.

Every finalized block and database reload checks that accounts plus locked and spendable funds plus cumulative burn equal the cap. Supply and schedule calculations use integer base units. Consensus uses block timestamps from height two, the first post-genesis commit timestamp, and 365-day years. The lab never changes a real token. No in-place migration is supplied.

Annual validator release amounts in lakh are 200 for years 1–5, 150 for 6–10, 75 for 11–20, 40 for 21–30, 20 for 31–50, 5 for 51–75 and 3 for 76–100. The cumulative schedule is prorated by seconds, rounded down then differenced to avoid cumulative rounding loss. Participation uses the preceding commit. Missed slots and misconduct evidence affect eligibility. When nobody qualifies, the scheduled amount moves into the future pool. After year 100 the future fund pays at most 3 lakh MSL per 365 days, prorated and limited by available balance. It can run out. Long gaps between blocks can concentrate accrued rewards among the signers of a single commit. This needs further work before real deployment.

The team lock has no release through year three. In years 4–8, 9–13, 14–18, 19–23 and 24–25, the contract logic unlocks 20%, 25%, 25%, 20% and 10% respectively into the team fund. The team has no unilateral withdrawal key.

## Fees and burn

Initial fee is 0.001 test MSL. Active signers share 45%, eligible standby operators 5%, development 10%, security 7%, emergency 5% and ecosystem 5%. Burn is 0% during year one, during a governance pause or when the validator and future reserves together fall below 3 lakh MSL. Otherwise the prior UTC day's payment count sets the rate to 1%, 3% from 1 crore payments or 5% from 10 crore. The future pool gets the remaining 23%, 22%, 20% or 18% plus any unclaimed shares. The example 3% burn therefore leaves 20% for the future. No user's idle balance is burned.

## Treasury and fee governance

Use independent operators on an isolated testnet. Sign the same network, membership epoch, sequence, pool, amount and destination. Check /v8/economy for epoch and last sequence. The next sequence is one higher. Amounts below are in base units. Example for epoch zero and sequence one, with a reviewed fee of 0.0005 MSL.

    ./msl budget8 HOME 0 1 fee 50000 - a.vote
    ./msl combine8 HOME a.vote b.vote c.vote > budget.json
    curl -fsS -H 'Content-Type: application/json' --data-binary @budget.json http://127.0.0.1:31003/v5/submit

Each signer produces a separate file. More than two thirds of the active set must approve. One proposal can be queued at a time. The 48-hour delay begins on acceptance. Epoch changes invalidate outstanding proposals at settlement. The last 50 budget events and current proposal are available in the local API. No early execution or emergency bypass. There is no cancellation operation. Review the address and amount before signing.

For fee changes use 100 through 100000 in multiples of 100 and a dash destination. For pauseBurn use 1 to pause, 0 to resume, with a dash. For a payment specify development, security, emergency, community, ecosystem, treasury, liquidity or team and a valid p5 destination. Each payment is limited to the available unlocked balance and at most 10 lakh MSL. Validator, future and locked team funds cannot be withdrawn through this interface.

## Simulation and oversight

Open /economy for live local telemetry. The standalone HTML embeds a captured testnet snapshot. Simulator inputs are examples, and client-side projections use approximate floating point. Change daily payments, average fee, validator count, costs, year and opening reserve. The calculator estimates fee revenue, validator margin, break-even volume, unlocking and reserve coverage. It models a constant prior-day volume, a full standby set and no governance pause. It does not predict adoption, asset prices or real operating profits.

The activity monitor uses a transparent heuristic over up to 1,000 recent payments. It combines reciprocal equal-amount pairs and concentration of senders. Ten or more samples are required to display a score. The indicator is advisory. It cannot prove manipulation. There is no trained financial AI, automated account seizure or autonomous monetary policy. Treasury and node reports should be independently reconciled. The wallet verifies account proofs. The dashboard reads the node directly.

The ten services and six roadmap phases are planning entries in the dashboard. Wallet test payments and node APIs work locally. Merchant operations, cross-border banking, identity verification, fiat-backed assets, exchange and payment partners are not deployed. No investment, audit certification or real-world liquidity is provided.

## Verification

Run make test and go vet ./... with the toolchain in QUICKSTART.md. Run bash testnet/economy-check.sh NEW_DIR for a local signed treasury vote. Run NODE_PATH="$PWD/wallet5/node_modules" node testnet/wallet-check.cjs after installing JS dependencies. Use different lab directories and run one cluster at a time. See RESULTS.txt for the exercised subset.
