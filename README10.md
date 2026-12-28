# Mythical System Labs 10.0 • Private cluster lab

This bundle adds an experimental cluster layer around the unchanged v9.0 Go and Rust node. All assets are disposable. It creates separate test economies. Never total their balances as a single MSL supply. No public deployment or real funds.

## Reproduce on Linux amd64

Use Debian 13 with the runtime libraries in STORAGE.md, Node 24, jq, curl, Bash, OpenSSL and coreutils. Run from a clean extraction, on a private host with ports 31000–31143 and 32000–32043 unused. Avoid using a shell configured for existing validators. Do not import any production keys.

    sha256sum -c --quiet SHA256SUMS
    bash testnet/preflight81.sh sandbox
    node testnet/groups10.cjs

Save the printed disposable lab path. After a successful exit, pass that path to the next command. It requires stopped nodes and creates new test data beneath the lab only. The lab contains private test keys and should stay private.

    bash testnet/drill10.sh /tmp/msl-10-REPLACE

The first exercise creates two CometBFT networks. Each has four distinct voting validators and one observer. Each stores its own RocksDB state. The script signs four transfers per group per round, submits concurrently, checks nonces from five endpoints per group with the wallet WASM verifier, then checks all recipient balances on each group’s five nodes. It stops one group, measures progress on the other, restarts the first and verifies a recipient balance. ROUNDS10 defaults to 8 and accepts 1–1000. This is an accelerated local confirmation workload with verification and polling overhead. It does not measure maximum throughput.

## Routing boundary

The Go CLI accepts an array of two objects in routes.json. Each has a network field with the full trusted lowercase digest and a url field with an HTTPS origin or loopback HTTP origin. Supply the signed wallet Transfer JSON through standard input.

    ./msl10 route routes.json < signed-payment.json

The low bit of the first SHA-256 byte of the ASCII p5 address selects group 0 or 1. Sender and recipient must agree. The router checks the signer, signature and network before sending. An accepted submission is queued only. Verify finality separately. The included client exercises this policy. Existing wallet and direct submission endpoints do not enforce it. The groups have independent genesis supplies, no shared settlement or cross-group atomic transfers. This is a partitioning experiment. It cannot migrate a live ledger or provide consensus-enforced global sharding.

## Separate server setup

Use QUICKSTART.md to enroll and verify independent operators and complete a separate founding ceremony for each group. Never copy a lab validator to a second signing host. Use one fresh home per operator and private VPN connectivity. Restrict P2P ingress to enrolled hosts via host firewall. Use fresh Comet configurations with duplicate IPs disabled. Set addr_book_strict to false for private addresses only. With the verified group network hash and at least two different remote node IDs, run on each machine under supervision.

    bash testnet/host10.sh "$HOME_DIR" "$NETWORK_ID" 10.20.0.1 32000 "$ID2@10.20.0.2:32000,$ID3@10.20.0.3:32000"

The launcher accepts RFC1918 or loopback IPv4 addresses and five-digit ports 10000–59999. ABCI, RPC and the wallet API use loopback on base+2, base+1 and base+3. It disables discovery and sets persistent peers. A peer list alone does not restrict inbound traffic. Use the HTTPS gateway instructions in QUICKSTART.md for authorized remote testing. Run node testnet/bench.cjs /private/new-config.json for a separately provisioned single-group remote benchmark. No remote machines or gateways are included.

## Backup and repair

Use STORAGE.md for MSL_BACKUP_KEY and full replicas. In addition, provide three independently mounted directories A, B and C, plus a trusted local catalog, all pre-created per node. Verify mounts before each run, including after reboot. Keep an independent protected copy of the catalog, backup key, founding material and authenticated checkpoint roots. Schedule this command after checkpoints as needed.

    bash testnet/backup10.sh "$HOME_DIR" "$CATALOG" "$A" "$B" "$C"

This scans encrypted archives, splits each into two padded halves and one XOR parity fragment and checks each write. On subsequent runs it checks the source against its catalog and repairs a single missing or corrupt part from the other two. Repeated scans read historical files. A failed mount requires operator attention. The trusted digest must be preserved separately. For disaster recovery use any two intact parts in their original slots, with an empty directory for the missing slot.

    ./msl10 restore recovered.archive "$TRUSTED_SHA256" "$A" "$B" "$C"
    ./msl10 repair unused "$TRUSTED_SHA256" "$A" "$B" "$C"

Follow STORAGE.md for restore6 to a fresh observer with the trusted app hash. Never restore old signing locks. Parity files do not count toward the v9 checkpoint pruning threshold. The existing full replica checks remain necessary.

## Rebuild and measurements

The cluster helper uses only the Go standard library. To rebuild it with Go 1.24 or later and test the fragment logic, run

    (cd cluster && export GOFLAGS=-buildvcs=false && go test ./... && go vet ./... && go build -trimpath -o ../msl10 .)

The execution-only Rust stress test excludes the storage module via cfg test. It runs the existing shard kernel, checks nonces, fees and conservation and excludes signatures, consensus, disk and networking.

    rustc --edition=2021 --cfg test -O stress.rs -o stress-run
    ./stress-run

See RESULTS10.txt for this run, RESULTS.txt for previous v9 results and QUICKSTART.md for original node build dependencies. The original node binary is unchanged. No external audit, real multi-host deployment, WAN results, production token or public payment service.
