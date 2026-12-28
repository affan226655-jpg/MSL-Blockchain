# Mythical System Labs · MSL 4.0 testnet

**Use fresh directories and test coins.** Version 4 changes the genesis protocol and validator application. Never point it at an older database or an existing production service. The Linux x86-64 executable requires OpenSSL 3 and glibc. Rebuild with Go 1.24.4, Rust 1.85.1, GCC, OpenSSL development headers and make. Run make test in the extracted folder. Use a trusted host and keep the dashboard on loopback.

## Run all six nodes locally

    umask 077
    export MSL_PASS_FILE="$PWD/test.pass"
    openssl rand -hex 24 > "$MSL_PASS_FILE"
    export MSL_BACKUP_KEY="$PWD/archive.key"
    openssl rand 32 > "$MSL_BACKUP_KEY"
    ./msl mesh-init demo
    ./msl lab demo

Use these example paths only in a new, private test directory. Do not overwrite existing secrets. Open http://127.0.0.1:22005/security on that computer. For a second terminal in the same directory run

    export MSL_PASS_FILE="$PWD/test.pass"
    ./msl send demo 5 1 2 15000

Compare the finalized tip on ports 22005 and 22000. The console refreshes every five seconds. Freeze view before examining the last eight locally stored headers. Controls opens the confirmation form. PAUSE stops this node's voting and submissions. It does not stop other nodes. Review logs and use ./msl resume demo/node-5 for an ordinary node. Protected signers have a separate two-admin procedure in TRUST.md. Do not expose the dashboard, wallet or admin ports publicly. The loopback console trusts the local OS user.

## Backups and recovery

Enable the raw 32-byte MSL_BACKUP_KEY before the first checkpoint. Protect a separate offline copy of the key. Set MSL_REPLICAS before starting nodes to a colon-separated list of absolute directories on privately mounted storage, for example /mnt/msl-west:/mnt/msl-east. Each path must exist and be writable. Mount timeouts affect checkpoint processing. Missing replica storage prevents completion of that backup. Monitor the audit log. No remote storage or server was provisioned.

Every 64 blocks the node verifies a certified checkpoint, encrypts it with AES-GCM using a fresh HKDF-derived data key, writes each copy, and records an anchor before checkpoint replacement and pruning. Treat anchor.json as trusted local state. Restarting with a corrupt checkpoint triggers recovery from a matching authenticated replica, then local suffix replay. Wrong keys, mismatched digests and invalid certificates are rejected. The backup excludes wallets, voting locks and validator credentials. It cannot reconstruct a lost validator or repair arbitrary corruption. Never roll back signing state. Old archive files require operator-managed retention.

To run an independent read-only checkpoint viewer, copy the trusted network.json and node-5/checkpoint.json to the same relative paths in a separate observer directory. Refresh the checkpoint atomically from a trusted source. Run ./msl explorer observer 5 and open http://127.0.0.1:26005/. The JSON view verifies checkpoint certificates against genesis. A missing or unverified checkpoint returns 503. Check freshness separately.

## Security and hardware

The application checks selected file hashes every 30 seconds against process-start values. Changes to monitored files or the executable cause safe mode and process exit. The hash-linked audit.ndjson file records local events. Store an independent copy of the latest log digest for stronger tamper detection. A local administrator could rewrite an entire log or startup files. This is file monitoring, not enclave execution or memory attestation.

Use ./msl ek-check EK.der VENDOR.pem CHAIN.pem DEVICE-SPKI.der for an offline endorsement certificate check. Use an empty chain file if directly issued by the trusted root. Supply the device public key independently in DER SubjectPublicKeyInfo format. Supply genuine manufacturer roots through a trusted channel. The check requires the EK purpose OID, chain validation and public key match. It is separate from TPM quote enrollment and does not establish the EK-to-AK link or check vendor revocation. Production use still needs credential activation, supported device tests and a hardware-specific trust review. See TRUST.md for TPM quote policies, revocation through quarantine, replacement, PKCS#11 and Android approval. No physical hardware or enclave was tested.

The Rust traffic classifier uses small synthetic examples. Go tracks a 10-second window per authenticated peer, limits work according to concurrent load and holds repeated invalid senders for 20 seconds. Simultaneous holds and four distinct pending senders paying the same destination in a minute generate review events. These are heuristics with false positives. The local interface shares a single traffic bucket. Review consensus conflicts in /consensus. Do not treat these signals as evidence of human identity, collusion or immunity to volumetric attacks.

## Network and cryptography

See NETWORK.md for two bootstrap peers, outbound-only participants and separate host bundles. Optional Regions in mesh.json is an array in seat order. Each entry can provide Label, Latitude and Longitude. Use approximate datacenter coordinates only. Direct links are preferred. Relay candidates are ranked by configured geographic path length and open stream count. No inferred IP geolocation. The map is a coordinate grid. Only local processes were tested.

TLS 1.3 requires X25519MLKEM768 on node and signer connections. The BLS beacon uses a four-of-six threshold and Kyber DKG roles in a single bootstrap process. The host sees all shares. This is a local multiparty protocol exercise. Independent ceremonies across distrustful hosts and general private computation are outside this build. Candidate enrollment adds a noninteractive proof of knowledge of the TLS signing secret bound to the application. It does not hide transaction amounts. Automatic rotation applies to backup data keys, not validator identities. See GOVERNANCE.md for approved seat replacement.

## Operator release approvals

Inspect the binary and independently obtain its expected SHA-256. Each operator votes locally once per positive release epoch using the node transport identity. Example for seat 0 and epoch 1

    ./msl release-vote demo 1 ./msl 0 EXPECTED_SHA256

Verify four distinct vote files with the same network, intended epoch and exact binary before manual installation.

    ./msl release-check demo 1 ./msl vote0 vote1 vote2 vote3

This offline check neither installs software nor changes consensus rules. Operators must track the current epoch independently. Public candidate applications still require four approvals. The network has six voting seats. Use a separate engineering review before public deployment.

## Test evidence

RESULTS.txt records the suite and a separate transfer run. The APK source is the previous Android companion. This release changes the node and operator controls, with no new Android binary. Earlier stress figures in CORE.md are historical. The optional million-transfer stress test was skipped for this build.
