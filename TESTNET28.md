# MSL Pay 28 · temporary testnet

[Explorer, faucet and wallet API](https://msl-pay-testnet-28.resilientdot128.chatgpt.site) · Test coins only. No fiat settlement. The public service depends on an active lab session. Its nine nodes share one host. There is no uptime or geographic redundancy guarantee.

1. Install the [wallet](wallet5/README.md). Preserve existing encrypted backups before updating. Use a separate test account. For existing custom configurations select Profile → Network settings → Use MSL public testnet.
2. Copy your public p5 address from Receive. Paste only the address into the faucet. Assume transfers, balances and addresses are public. The site processes network metadata to limit requests. Never submit wallet files, passwords, recovery material or private keys.
3. Allow several blocks for five separate transfers of 20 test MSL. One claim per address and connection per 24 hours, up to seven sponsor slots. Partial credits can be delayed. Check history before retrying.
4. Send 1 test MSL to another test wallet. Check the recipient and fee first. Wait for verified history before treating a submission as paid. Keep the app open for periodic refresh. Explorer lists recent activity from tracked accounts and is not an archival index. TPS reflects recent block traffic, not maximum capacity.

## Deployment boundary

Network da772e68752bafc3dc248fc5dc889a288ab20bc27b2219fbb361e3b715185e3b
Validator fingerprint 485799f1ef4b7d05d3c3ce6d1998401c217ac57cd8b38dbeea7c9f99408c639b

The Linux Go connector (go build ./cmd/relay28) polls the HTTPS worker. For a separate deployment change the origin and pins in the wallet, worker and connector together. Bind the worker to DB with the included SQL migration and configure MSL_LINK as a private 64-character random credential matching relay.key. The connector runs in a protected working directory with test sponsor files wallet1 through wallet7 (raw P-256), relay.key and persistent claims.json. Never commit this directory. The public worker receives signed transfers, not wallet keys.

The connector uses the existing lab port layout. Wallet reads try ports 38183, 38143 and 38103. This fallback does not replicate the public gateway, connector or faucet state. The service exposes selected native wallet operations only. A stalled session can leave submissions pending. Check verified history after recovery. No validator or consensus migration is required.
