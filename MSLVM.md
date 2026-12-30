# MSLVM · Solidity sandbox

This upgrade is disabled by default. It introduces no new genesis, wallet keys,
validator set, native allocation or public service. The sandbox RPC derives
a 49-bit EVM chain ID from the complete network identifier. It does not use
91938236. Verify the full genesis, trusted network, current validator pin and
operator roster independently before connecting any signer. Never combine
wallet sandbox balances and historical archive balances.

## Rollout for operators

1. Build the native application with the Go and Rust dependencies described
   in the main README. Build the current edge41 and scan40 commands. Run
   `go test -count=1 ./...`, `go vet ./...` and an independent replay on each host.
   Stop rollout on any app hash difference. Retain the signed pre-upgrade
   checkpoint and vote locks. Do not roll back a live validator.
2. Upgrade all replicas before the existing PoES governance process schedules
   a policy with VM50 enabled and MaxKiB39 set to 2048. Both the adaptive
   capacity rules and VM50 must be active. Activation occurs at the approved
   epoch boundary. Disabling VM50 stops VM writes and leaves state intact.
3. Configure [private mirrors and guarded edge submission](OPS49.md). Require
   the actual validator and operator pins, separate mirror exports, hybrid
   endorsements, GuardDir and private upstreams. Keep the old public proof
   archive separate. Restrict direct ABCI and application access.
4. Run the following from an account with read-only access to the mirror
   exports. An optional systemd unit is in ops49. Never mount a signer home.

```sh
msl vm-rpc50 /etc/msl49/mirrors.json 127.0.0.1:9850 http://127.0.0.1:9703
```

Open http://127.0.0.1:9850/ locally. The same URL accepts JSON-RPC POST.
Keep this experimental endpoint private. Two fresh signed mirrors are required.
Reads and simulations run on the RPC host. Only signed submissions reach the
configured gateway. A queued hash is not proof of execution. Confirm a successful
receipt from the signed checkpoint and check the event emitter, order ID, payer,
merchant, operation and amount. Persist merchant receipts externally.

## Wallet and developer workflow

Use a disposable injected wallet with no real assets. Studio can request a
network switch, preview gas, deploy the sample ERC-20 or custom creation bytes,
and request signing. The sample artifact mirrors evm12/preview.json and uses
the existing Preview.sol and OpenZeppelin license. Compare the **runtime**
bytes in Explorer. This does not prove that supplied Solidity source compiles
to those bytes. Browser wallet support is experimental.

The displayed p5 address is a **one-way deposit route** derived from the full
network and Ethereum address. Send test coins through the regular MSL Pay
flow only after checking both identifiers. Deposits require a valid VM transaction
from the destination signer to move into the VM. There is no native withdrawal
path. Never deposit to a contract, exchange, or an address without a signing key.
One native base unit converts to 10,000,000,000 VM units. Total native supply
includes VM backing once. Gas fees remain in the VM fee account 0x0802.

Supported methods include eth_chainId, net_version, eth_accounts (empty),
eth_syncing, eth_blockNumber, eth_getBlockByNumber (latest projection),
eth_getBalance, eth_getCode, eth_getStorageAt, eth_getTransactionCount,
eth_estimateGas, eth_call, eth_gasPrice, eth_maxPriorityFeePerGas,
eth_sendRawTransaction, eth_getTransactionByHash and eth_getTransactionReceipt.
Only current state is available. Block hashes are deterministic VM identifiers
derived from network and height, not Comet commit hashes. There are no archive
queries, subscriptions or batch requests. Additional methods are msl_network,
msl_sample, msl_deposit, msl_order, msl_verify and msl_sendSponsored.

## Execution and limits

The Go-Ethereum Cancun VM runs protected legacy, access-list and dynamic-fee
transactions. The VM checks network, signer, nonce, balance and gas. Gas is
bounded at 3 million per transaction and the effective price minimum is 1 gwei.
The base fee is zero. Accepted reverts consume gas and nonce. An invalid
envelope is rejected before settlement. An optional sponsor signs the distinct
SponsorDigest of the signed transaction hash with a separate test key.
msl_sendSponsored takes the raw signed transaction and a 65-byte recoverable
signature. Recovery ID must be 0 or 1. Limits are 300,000 gas and 10 gwei
maximum fee per gas. Sponsor funds must already be in the VM.

The state is committed through Snapshot5 and the existing MSL app hash, storage,
delta, backup and signed mirror paths. The VM rebuilds an in-memory state
database for execution. The serialized VM state is limited to 1 MiB, including
up to 128 recent receipts. Capacity exhaustion rejects writes. This is a small
sandbox. Benchmark before expanding. Up to four transactions execute in parallel
on private copies and are checked against ordered replay. Conflicting results
use the ordered state. This intentionally adds overhead.

MSL_PAY at 0x0000000000000000000000000000000000000801 accepts CALL only.
Solidity callers can use abi.encodePacked(uint8(operation), bytes32(order),
address(merchant), uint64(expiryBlock)). The input is exactly 61 bytes.
The native gas cost is 115000 plus 20 per input byte. Order IDs are unique
per immediate caller. Operation 1 pays immediately with zero expiry. Operation
2 locks value until a future expiry. Operation 3 releases before expiry.
Operation 4 refunds at or after expiry. Settlement repeats the original terms
with zero attached value. Transfers do not invoke recipient callbacks. Logs
use MSLPayment(bytes32,address,address,uint256,uint8) with the first three
fields indexed. For refunds the destination topic is the payer.

The existing monitoring model remains advisory. Independent security and supply
audit, full MetaMask testing, sustained multi-host replay, production backup
capacity, public deployment and live activation remain outstanding.
