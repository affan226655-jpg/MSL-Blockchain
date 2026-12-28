# MSL 13 · Offline operations and developer tools

This release extends the existing 11.1 node with optional tools. It leaves genesis, consensus validation, validator keys, network hash and balances unchanged. The original network has not restarted. ID 91938236 remains reserved in project metadata for a planned mainnet.

## Inspect the public archive

Build with make. Run these commands from the repository root.

```sh
./msl archive13 evidence > /tmp/msl-index.json
./msl archive13 evidence /tmp/MSL-Explorer-13.html
```

The first form emits JSON for local software. The second creates a new standalone mobile-friendly HTML file. The exporter checks the signed state at 140 against the compiled network and validator pins, verifies Comet block links back from the signed header at 141 and matches payment hashes and heights to the state history. It checks 140 blocks, 5 payments and 12 accounts. An HTML copy does not revalidate itself on opening. Regenerate from trusted sources if it changes. No block or balance beyond 140 appears in this view. Record 163 still lacks the matching signed header at 164.

## Back up, restore and verify an observer

Set MSL_BACKUP_KEY to a protected file containing exactly 32 random bytes. Keep the key separately and preserve it across backups. Set MSL_REPLICAS to a colon-separated list of existing private absolute directories. Use distinct storage for production copies. Mode 0700 is recommended. Keep the trusted height and root outside the backup location.

```sh
./msl backup13 evidence/block140.json /private/archive
./msl restore13 "$ARCHIVE" "$HEIGHT" "$ROOT" /private/new-observer
./msl scrub13 /private/new-observer "$HEIGHT" "$ROOT"
```

ARCHIVE is the full path to the encrypted .archive file. Retain its adjacent .archive.proof containing public founding information and signed header. For the shipped height 140 the root is 35219b9ae3e9e9f4d5ae7481431c23b3408c2a2dffcda74f2d2bbaa1dc46bdbc. The commands verify replicas, authenticate the compressed state and reassemble the partition files for inspection. Restore only creates a fresh observer directory. It never starts a signer or overwrites a running node. The scheduled archive job in ops12 also includes the proof when present.

### Separate cold backup for an operator

Use bash ops12/cold13.sh STOPPED_HOME LOCAL_RESTIC_REPO only on an isolated machine with all node processes and signers stopped. Use a dedicated local filesystem repository initialized separately. Set RESTIC_PASSWORD_FILE to a separate mode 0400 or 0600 file outside both paths. Set OFFLINE_CONFIRMED to the original network hash only after reviewing the stopped home. The script checks paths, home lock, expected files, founding network and initial pin. It backs up the entire directory including secrets and runs a full Restic read check. Do not use a shared repository. Keep recovery credentials offline. No key material is included in Git. Presence checks cannot validate an operator's signing history. External signers, hardware secrets and off-directory locks require separate operator procedures. Never start a restored validator until signing state has been reconciled and the old signer is fenced.

## Proposer and wallet

Set MSL13_PACK=yes on a node to enable local proposal packing. It skips exact duplicates, repeated sender nonces, malformed JSON and candidates that exceed the remaining byte budget. Other candidates retain their order. The first candidate for a sender and nonce wins that slot for this proposal. Final transaction checks remain unchanged. This is opt-in and may defer retries. No network speedup is claimed.

The web wallet stores contact names and addresses in local browser storage by network and account. Contacts are not encrypted or trusted identities. The signing screen refreshes wallet proofs before signing and checks the selected endpoints, account, daily limits, nonce, fee and balance. Reviews expire after two minutes. Reopen the transfer if details change. Existing installed apps require a rebuild to include these web assets.

## Local EVM journal

```sh
cd evm12
go run . ../networks/msl-mainnet.json /tmp/msl-demo 0x2222222222222222222222222222222222222222 17
go run . ../networks/msl-mainnet.json /tmp/msl-demo
```

The first command executes 17 base units of the bundled Solidity DEMO token from a simulation account. It writes an atomic receipt journal. The second replays receipts and serves a read-only snapshot on loopback port 18645. Query msl_demoReceipts for execution gas and linked IDs. Restart to refresh after offline changes. The 10,000-entry journal detects inconsistent replay but has no external trusted anchor. It is editable local simulation data. No network fees, user contract deployment, Ethereum transaction broadcast or native token transfers are available.

## Build and test

Run make check13 with the native dependencies, Rust, Go and Node installed. The Go SDK in sdk13 validates account proofs against caller-provided pins and height. The Rust and JavaScript helpers parse exact MSL amounts. JavaScript also filters exported payment history. These are starter APIs. The CI definition runs tests and checksum checks without deploying.

Local tests included an encrypted two-directory backup, Restic restore and shard verification, corrupted archive rejection, a cold backup with dummy operator files, proposal selection, a mobile-width archive and mock wallet review, and EVM restart replay. No original keys were present. Live WAN consensus, distributed shard databases, new consensus rules, physical hardware testing, AI validation, full smart contracts, independent audit, and cloud deployment remain outstanding.
