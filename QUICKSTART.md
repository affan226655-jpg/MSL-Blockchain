# MSL 9.0 • Independent validator and wallet testnet

Test assets only. See STORAGE.md for v8.1 migration. Keep all earlier labs separate. The older MSL 4 commands, storage, addresses, beacon, approval companion and security console are separate. This package has no hosted RPC, public token value or fiat gateway.

## First run

1. Use the Android APK or load the unpacked wallet5/web directory in Chromium extensions developer mode. Click the extension icon to open a wallet tab. Create a portable account, use a unique password and copy the encrypted backup to private offline storage. Never send the backup or password to an operator. Copy just the p5 public address.
2. Extract the core ZIP in a new private folder on Linux x86-64 with Bash, OpenSSL 3 and glibc. Open a terminal in that folder. Replace the placeholder with your public address.

       chmod +x msl testnet/cometbft testnet/*.sh
       bash testnet/demo.sh my-lab YOUR_P5_ADDRESS

3. Wait until the command prints the wallet API and network ID. In the browser extension open Network. Enter http://127.0.0.1:31003 and the 64-character ID and the validator pin printed by the lab. For a second proof source enter http://127.0.0.1:31043. Save and sync. The first account starts with 12,500,000 test MSL plus earned rewards. Additional founders use disposable addresses in this demonstration. Create a second account and use Receive. Copy the address or save a QR image. Switch to the funded account, send a small amount, then sync both accounts after several blocks. The fee is 0.001 MSL initially per transfer. A queued response only records mempool admission.
4. Stop the local cluster with Ctrl+C. Restart using bash testnet/local.sh my-lab. Never run two copies of a validator. The lab creates private keys in my-lab. Never share this directory.

For phones use the HTTPS origin of a trusted gateway that forwards only GET /v6/proof and POST /v5/submit plus OPTIONS to the wallet API. The app does not accept plain HTTP. Loopback on a phone points to the phone. Keep ABCI, administrative interfaces and Comet RPC private. This build does not supply a hosted HTTPS gateway. Protect the gateway with rate limits and preserve CORS response headers. Android uses the local asset origin https://wallet.msl.invalid and iOS uses a bundled document. Neither wallet sends private keys to the API.

## Validator console

Open http://127.0.0.1:31003/validators on the lab host. The local API is /v7/status. Start with VALIDATORS.md for the candidate lifecycle and two automated test scenarios. Keep the local console private. Check the new wallet pin after validator changes.

## Independent operators

Every operator runs this command on their own machine using a fresh private directory and a distinct wallet address.

    bash testnet/install.sh /private/msl YOUR_P5_ADDRESS

Use a separate operating system account per validator. Share public.json, its digest, node ID and peer address via authenticated channels. Retain the rest privately. Review all identities and verify ownership of each advertised validator key out of band. Application signatures prove control of a governance key. They do not prove uniqueness of a person or possession of the advertised consensus key.

For genesis, collect the public registrations. Every participant can compute the same sorted list using identical files. Independently agree on the printed digest. Example for four participants

    ./msl roster members.json a.json b.json c.json d.json
    mkdir -m700 exchange
    ./msl ceremony /private/msl members.json REVIEWED_DIGEST exchange

Run the ceremony concurrently. Replicate only the public deal, response and seal files from exchange to all participants using authenticated file transfer and atomic renames. A shared folder is convenient in a lab. Independent folders with peer-to-peer copying also work. Each process uses a separate secret scalar. No master key or administrator is required. One operator can stall bootstrap. All participants must complete the run within eight minutes per awaited packet. Abort on mismatches. Restart a failed ceremony with fresh identities and a fresh roster, never by deleting the session guard. Archive the verified founding.json and compare the printed network ID and config/genesis.json hashes across operators before launch. The BLS key authorizes genesis only. Online voting uses CometBFT Ed25519 validators.

Configure config/config.toml under the private home. For default Comet ports use proxy_app tcp://127.0.0.1:26658, RPC tcp://127.0.0.1:26657 and P2P tcp://0.0.0.0:26656. Set persistent_peers to at least two independently operated nodeID@host:26656 entries. Only permit intended peer traffic. Start the application and the peer in separate supervised processes.

    ./msl chain /private/msl 26656
    ./testnet/cometbft start --home /private/msl

The wallet port is 26659 in this configuration. The application stores its committed ledger atomically. Back up signing state and keys under separate controls. Never restore stale consensus signing state. Avoid using the demo's duplicate-IP settings on real networks.

## Joining after genesis

A candidate runs the installer and obtains the verified founding.json and independently confirmed network ID. Before starting a fresh observer run

    ./msl join /private/msl founding.json NETWORK_ID

Configure peers and start both processes. Wait for synchronization. Follow VALIDATORS.md for signed registration, review, activation, removal and failover. Each member has equal power. There are 4 to 32 seats.

## Version 8 operator guide

Read wallet5/README.md before testing limits, device approvals and recovery. Network and pin are trust anchors. On a stopped node run ./msl current-pin HOME after a membership change has activated. Compare the network, pin, state height and application hash with independent operators. The pin command alone returns the initial set. Never automatically adopt a pin supplied by an untrusted endpoint.

The node executes disjoint batches of up to 32 payments, with dynamic 1/2/4/8 Rust execution lanes and ordered fallback on conflicts. Comet replicates each block to all validators. This is local parallelism, with no independent consensus group per shard. The wallet checks a signed next-height header and the preceding account commitment with WebAssembly. The application still recomputes the wallet tree and compresses full state on commit. Comet block replay catches up missing history. There is no incremental state snapshot exchange. Do not prune Comet blocks needed for replay.

### Signer isolation

For a disposable local demo generate a new pair-specific CA, then run the demo in the same shell.

    umask 077
    export MSL_TEST_PKI="$PWD/pair"
    bash testnet/pki.sh "$MSL_TEST_PKI"
    bash testnet/demo.sh isolated-lab YOUR_P5_ADDRESS

Use that same environment on restart. The demo co-locates the signer and validator. For a separated installation, initialize Comet at both ends in fresh private directories. Keep the authorized signing key and latest data/priv_validator_state.json on the signer alone. Initialize a fresh token on the signer before founder enrollment by setting MSL_MODULE, MSL_TOKEN and MSL_PIN_FILE to your PKCS#11 module, token label and restricted PIN file, then running ./msl hsm-init SIGNER_HOME. Run founder on that home and use the resulting public registration. Keep operator.key offline after ceremony. The node and signer need the same verified founding.json and public registration. Never duplicate a live signing identity. Keep nodes behind a firewall. For the TPM gate on an independently verified machine use ./msl baseline SIGNER_HOME/baseline.json with UEFI Secure Boot and /dev/tpmrm0 available.

Run pki.sh daily on the isolated issuer with the same private directory to renew leaves with less than 24 hours remaining. Independently deliver each role directory to its host. Keep ca.key offline. Replace the pair CA before expiry. Set priv_validator_laddr in the validator config to tcp://127.0.0.1:31999. Only allow the signer host to contact the validator tunnel. Replace example placeholders below.

    ./msl tunnel6 VALIDATOR_CERT_DIR VALIDATOR_PRIVATE_IP:31998 127.0.0.1:31999 validator
    ./msl tunnel6 SIGNER_CERT_DIR 127.0.0.1:31997 VALIDATOR_PRIVATE_IP:31998 signer
    ./msl hardware6 SIGNER_HOME 127.0.0.1:31997

Use remote6 instead of hardware6 only for lab testing without the TPM gate. FilePV persists vote state. A SAFE marker in signer home or data inhibits remote signing. Fresh TLS sessions require mutual authentication and hybrid X25519/ML-KEM-768 key exchange. Membership and update votes use Ed25519 and ML-DSA-65. Comet block votes still use Ed25519. No end-to-end post-quantum claim applies. Runtime checks compare selected files and executable against startup fingerprints every 30 seconds. They cannot authenticate a machine compromised before startup. If compromise is suspected, isolate and halt that signer, enroll a fresh replacement through quorum governance and retire the old registration. Automatic emergency rotation is not implemented.

### Recovery and operations

Set MSL_BACKUP_KEY to a restricted file containing exactly 32 random bytes. Optionally set MSL_REPLICAS to colon-delimited absolute private mounts, unique per node. Every 64 heights the node encrypts an application snapshot. Check logs for failed writes. Keep the key offline separately. Test restore to a fresh observer with matching founding.json using ./msl restore6 NEW_HOME ARCHIVE TRUSTED_APP_HASH. Obtain the application hash for that exact height from an independently authenticated next-block header. Supply matching Comet history and configuration, then check catch-up before any promotion. A snapshot cannot recover validator lock state. Never start a validator from stale sign state. Automatic mirror repair handles a damaged primary record only when the mirror and stored digest survive in the same database.

Use testnet/sentry.sh on stopped, private nodes. Pass HOME, a comma-separated list of at least two peer-ID@host:port entries and validator or gateway. For gateway also pass the comma-separated private validator IDs. Restrict validator ingress to sentry hosts separately. This helper sets static peers, peer caps and discovery settings. It does not provision servers or firewalls. The API uses a shared request budget and an embedded Rust nearest-neighbor classifier with fixed examples. Abnormal requests can temporarily throttle other clients. Public deployments need upstream filtering. Alerts about multiple senders or missed votes are investigation signals only.

    ./msl observe6 NETWORK_ID PIN P5_ADDRESS 2592000 ORIGIN_A ORIGIN_B >health.ndjson

The monitor samples signed proofs every ten seconds for up to 30 days. Investigate stalls, missing peers, repeated missed vote pairs and any conflicting roots. Alert routing and log archival are operator responsibilities. Restart with a newly verified pin after membership changes.

For updates, review an artifact independently. Each current operator on a stopped, synced node runs ./msl vote6 HOME SEQUENCE BINARY EXPECTED_SHA256 VOTEFILE. On the receiving stopped node use ./msl accept6 HOME SEQUENCE BINARY VOTEFILE1 VOTEFILE2 VOTEFILE3 with more than two thirds of the active set. The command records the sequence locally and verifies the file, leaving installation to the operator. Preserve release6.json against rollback. Recheck the hash immediately before installation.

### Build and assessment

See STORAGE.md for RocksDB and compression dependencies. Use Linux amd64, Go 1.26.12, Rust 1.85.1, GCC, libssl-dev, Make and Node 24. Run make, bash build-proof.sh and npm ci in wallet5 for JS test dependencies. testnet/check.sh runs regression, fuzz, rebuild, govulncheck and wallet checks with govulncheck on PATH. testnet/rebuild-comet.sh compares an upstream v0.38.27 build with pinned dependency upgrades to the included binary. The upstream fallback version text may show 0.38.26. The Apache 2.0 license is in testnet/LICENSE. Review GO-2025-3442 before exposing any peer. It remains a module-level advisory. See RESULTS.txt.

Run node testnet/bench.cjs for a disposable local five-node test. For an authorized multi-host test run node testnet/bench.cjs /private/new-config.json with an initially absent file. Fund the four ephemeral addresses with test coins on your isolated lab. Create that file with JSON keys net, pin and urls containing the verified network ID, validator pin and four to ten independent HTTPS origins. Expenses are test coins only. The keys disappear on exit. Measurements include confirmation waits and final proof reads. The separate engine benchmark runs with MSL_STRESS=10000000 go test -timeout=90m -count=1 -v -run '^TestSignedStress$' .

No independent audit, public bounty, public distribution, hosted infrastructure, physical hardware certification, cross-country measurement or completed 30-day endurance trial is included. Use only disposable accounts. Never use live funds.
