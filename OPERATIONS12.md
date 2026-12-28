# MSL operator tools 12

These tools extend the 11.1 codebase. No genesis, balances, network IDs, validator roster or consensus encoding changed. The original test network is offline. Mainnet ID 91938236 (0x57addbc) remains planned and unregistered in project metadata.

## What can be recovered

The published records at 131 and 140 include verifiable signatures. The stopped state at 163 lacks the matching signed header at 164. Never promote it to a trusted snapshot. Public history cannot restore the original private keys, latest vote locks, Comet database or operator secrets. No validator restart was attempted. A node needs its own consistent original home, journal, signing state and exclusive access to its signer. Check the last signed round against all surviving operator records before restoring. Do not run concurrent copies. Recovery of a signing quorum remains unresolved.

Build the node as described in README. To verify an observer copy on Linux, use a fresh private directory and validate the network and validator hashes in ops12/observer.json independently.

```sh
umask 077
./msl mirror12 /var/lib/msl/observer ops12/observer.json evidence/block140.json
```

For ongoing pulls, copy the configuration outside the repository and add Sources entries with Region and Origin (HTTPS origin without a trailing slash). Run the same command without the checkpoint argument, pointing at that configuration. An authorized serving node needs MSL12_EXPORT=yes. Keep the interface private. Every 30 seconds the observer tries local-region sources first, then other sources on failure or inactivity. It uses 64-height RocksDB checkpoints and requires a commit at the next height. An unavailable base can cause a full signed snapshot response. Headers, roster pin, network and app hash are checked before publication. A roster change requires a separately trusted pin update. Each generation stores accounts by shard and publishes one CURRENT.json after validation. Old generations are retained. Monitor disk capacity. A compromised local filesystem can roll back both the pointer and files, so retain an independent trusted height.

## Validator operations

- MSL12_DIRECTORY points to an operator-managed JSON file containing Network and Peers. Each peer has Origin and Duty (the base64 shard duty public key). Atomically replace the file for discovery on the next transfer. Maximum 32 endpoints. Only the two relevant committees are queried. A mismatched or invalid successful response temporarily excludes that endpoint for ten minutes in memory. No validator expulsion, slashing or quorum reduction occurs. Leaving this variable unset preserves MSL11_PEERS.
- An independent operator can run `./msl endorse12 RECORD NETWORK PIN HOME OUTPUT` locally with the existing operator.key. Preserve the per-height lock in HOME. Aggregate only public outputs with `./msl approvals12 RECORD NETWORK PIN VOTE1 VOTE2 ...`. These optional Ed25519 and ML-DSA-65 endorsements supplement a previously verified commit. CometBFT votes remain unchanged.
- ops12/msl@.service is a system-level template for a dedicated msl user with /opt/msl and writable /var/lib/msl. Use a private /etc/msl/run.env with NODE_HOME, PRIVATE_IP, PORT, PEERS and existing node settings. Only after manual recovery review set RECOVERY_REVIEWED to the trusted network hash. The startup check is a file presence and identity gate. It cannot detect a stale signer. Install the matching testnet/cometbft binary separately. The template has restart limits.
- ops12/edge.conf is an nginx example for a private VPN. Replace the hostname, certs, subnet and base port plus three. Apply per gateway. It limits requests and concurrent connections locally. No upstream DDoS service was deployed.
- Run `PORT=24000 REMOTE_ID=<id> bash ops12/operator.sh observe` with the actual base port and expected remote Comet peer ID substituted. It checks an inbound peer and reports economy signals for the pinned network. This is a reachability check after routing has been configured. It cannot determine NAT type. Existing activity scoring needs more live data for validation.
- Keep MSL_BACKUP_KEY and replica settings private on each node. For automatic uploads install ops12/backup.timer and the template. Set ARCHIVE_DIR, RESTIC_REPOSITORY, RESTIC_PASSWORD_FILE and restricted backend credentials in /etc/msl/backup.env. Use a dedicated, initialized Restic repository and an absolute archive directory. The backup job selects only matching checkpoint archives. It excludes validator keys and vote state. Store those separately through the signer operator's protected recovery process. Regularly run restic check --read-data and restore to an isolated directory before verifying recovered state. No cloud target was configured.

## Local EVM and wallet preview

Run `cd evm12 && go run . ../networks/msl-mainnet.json` and visit http://127.0.0.1:18645/ on the same machine. The page requests accounts on click and reads the injected provider's chain ID. It never switches networks. This is a local simulation with the planned ID. Do not add it as a live wallet network. The loopback JSON-RPC simulator runs Solidity bytecode with go-ethereum on disposable state. It supports eth_chainId, net_version, web3_clientVersion, eth_getCode, eth_call and msl_preview. Browser-origin RPC and transaction broadcast are disabled. DEMO has no monetary value. Rebuild preview.json with solc 0.8.30 and @openzeppelin/contracts 5.4.0 available to Node, using node compile.cjs.

## Verification on one machine

| Check | Observed result |
|---|---|
| Go root suite and vet | 51 top-level passes including fuzz seeds. Three opt-in skips covering PKCS11, legacy stress and TCP stress. TCP stress ran separately. |
| Rust engine | 8 tests passed |
| Signed TCP load | 10,000,000 verified in 286.14 seconds, averaging 34,948.49 transfers/s |
| Local cross-shard HTTP | Eight test servers, one missing committee rejected, both approvals accepted, replay rejected |
| Observer | Signed 131 to 140 fixture delta, rejected wrong commit, fallback to second HTTP source, rejected rollback and missing shard |
| Recovery drill | Restic encrypted a copy of signed record 140 under an archive fixture name. Integrity scan, byte comparison, key-file exclusion and restored observer verification passed. |
| Additional approvals | Fixture quorum, duplicate, altered signature and conflicting checkpoint checks passed |
| EVM | Go tests, vet, module verification, ERC-20 supply, balance and disposable transfer passed. Node mock provider test passed. |

Reproduce the separate throughput test after building the Rust library.

```sh
GOMAXPROCS=8 MSL_TCP_COUNT=10000000 go test -timeout=90m -count=1 -run '^TestSignedTCP12$' -v .
```

The workload used eight loopback TCP streams with eight independent account pairs per stream, batch size eight, ephemeral Ed25519 signatures and two execution lanes. It excludes consensus, durable commits, WAN latency and real balances. It does not estimate maximum network TPS. The existing integration suite uses temporary fixtures only.

Outstanding work includes live checkpoint serving and recovery, multi-country validators and NAT tests, sustained WAN consensus benchmarks, geographic traffic balancing, independent distributed shard execution and storage, production monitoring, network-wide DDoS response, independent audit, consensus signature migration, native EVM execution and persistent contracts, physical MetaMask testing, external chain registration and continuous cloud operations.
