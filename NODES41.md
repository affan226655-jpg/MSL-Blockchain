# Dedicated MSL services 41

This release separates public reads, account proofs and transaction ingress.
No change to the ledger, genesis, consensus rules, active IDs, signing keys
or voting power. All hostnames and IPs in ops41 are examples. Nothing
provisions machines or restarts the historical network.

## Build and test

Run from the blockchain repository with the Go toolchain from go.mod.

```sh
go test -race ./cmd/edge41 ./cmd/proof41 ./cmd/scan40
go vet ./cmd/edge41 ./cmd/proof41 ./cmd/scan40
bash ops41/smoke.sh
mkdir -p /tmp/msl41
CGO_ENABLED=0 go build -o /tmp/msl41/edge41 ./cmd/edge41
CGO_ENABLED=0 go build -o /tmp/msl41/proof41 ./cmd/proof41
CGO_ENABLED=0 go build -o /tmp/msl41/msl-scan ./cmd/scan40
```

The smoke test starts two synthetic read replicas and a gateway on loopback,
stops one, then both, verifies 503 and restarts one. The proof test rebuilds
a partitioned view from the signed height-140 fixture at its historical time.
A real wallet rejects that expired fixture. See [Scan](SCAN40.md) for archive
viewing and [operator recovery](OPERATIONS12.md) for validator prerequisites.

## Deployment map

| Zone | Suggested instances | Configuration |
| --- | ---: | --- |
| Private consensus | 8 original validators | Existing operator tooling and independent signers only |
| Private P2P | 4 sentries | sentry.conf, one static TCP listener per pinned peer |
| Synchronization | 3 mirror workers | observer-1 through observer-3 |
| History | 2 archive sources and 2 index writers | Independent block RPCs, separate views and databases |
| Public search | 3 readers | msl-scan on 9401–9403 plus edge41 scan on 9701 |
| Account proofs | 3 workers | proof41 on 9501–9503 plus edge41 proof on 9702 |
| Submission | 3 private upstream destinations | edge41 submit on 9703 |
| Operations | 2 monitoring and 2 backup hosts | prometheus.yml and independent Restic repositories |

Counts are deployment targets. For a four-host sandbox group private consensus,
private sentry and observer services, private indexing/database, and public
readers/gateways respectively. Co-located instances share a failure domain.
The supplied loopback examples assume same-host services or local tunnel
endpoints. Use authenticated private tunnels or HTTPS for remote upstreams.
Do not expose Comet RPC, the database, mirror files or metrics publicly.

1. Use the existing private Comet peer IDs and private network. The nginx
   stream template forwards TCP only. Set separate peer listeners and firewall
   rules, preserving peer IDs in testnet/host10.sh. These are transport
   proxies, not new consensus members. Never copy validator keys into them.
2. Install the native msl binary in /opt/msl per the existing build. Install
   edge41, proof41 and msl-scan in /usr/local/bin. Copy role JSON to
   /etc/msl41, set verified network and pin for one environment throughout,
   and replace invalid destinations. The supplied pin is for the archive
   network, not the wallet lab. Use separate origins for distinct networks.
3. Create dedicated service users matching the unit files. Bootstrap each
   mirror as msl-observer-N with the corresponding independent signed source
   and trusted checkpoint using mirror12 as described in SCAN40.md.
   Run msl-mirror@1 through @3, each on its own directory. Grant the matching
   proof user and authorized index writers read-only access to published
   generations via a read-only replica with matching ownership or explicit
   ACLs. Source files default to private mode. Do not grant access to any
   validator homes. Preserve atomic CURRENT.json updates.
4. Configure index-A.json and index-B.json from ops40/watch.example.json,
   use distinct observer pairs, dedicated archive origins, output directories
   and separate PostgreSQL DSNs in restricted index-A.env and index-B.env.
   Run msl-index@A and @B. Compare matching height, hash and root before
   manually promoting a standby. Do not mix writers or load-balance divergent
   projections. Replicate only the active public files as in SCAN40.md.
5. Run the ops40 reader units on three ports. Run msl-proof@1 through @3
   on the proof hosts. The worker reconstructs the exact canonical signed
   state from the private mirror, builds a local account tree, and verifies
   header signatures, network, pin and state root before serving. It stops
   serving on rollback or conflicting height. The wallet independently
   verifies every proof. The 90-second freshness check is unchanged.
   Slow 64-block checkpoints can cause proof outages. Monitor cadence and
   use fresh signed generations. Never relax proof expiry.
6. Configure submit.json with three private transaction ingress endpoints
   supporting GET /v11/network and POST /v5/submit. The signer stays in the
   wallet. The gateway checks envelope shape only. Existing chain admission
   performs signature verification. Network identity probes are routing
   checks, not cryptographic authentication. Require authenticated destinations.
7. Run msl-edge@scan, @proof and @submit with separate egress rules. Only
   scan replicas are reachable from scan. Only proof replicas are reachable
   from proof. Only transaction ingress is reachable from submit. Each pool
   checks health every five seconds, balances requests and limits concurrent
   handlers. Failed reads can try another healthy origin. A submitted POST
   is never automatically replayed. Check signed history after uncertain
   delivery. No history query triggers proof generation or a chain fallback.
8. Install ops41/public.conf in nginx http context with TLS and rate limits.
   Route only the included endpoints on this dedicated origin. Preserve
   separate wallet hosting, faucet and merchant endpoints. Keep nginx cache
   local to this network. Use separate instances per network. Install the
   unit files in /etc/systemd/system on the relevant hosts and reload systemd.
   No external CDN, Redis cluster or cloud infrastructure is provisioned.
9. Scrape /metrics privately using the Prometheus example. Alert on zero
   ready backends, growing errors, stale and disputed checkpoints. On each
   backup host install Restic and jq, initialize a separate encrypted remote
   repository, set RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE in backup.env
   and enable msl-backup.timer. The helper restores and byte-compares each
   index snapshot. It does not back up validators or database WAL. Keep
   signed evidence and private recovery procedures separate.

## Release boundaries

No live network, multi-country deployment, external security review or
production failover is asserted. The public reader remains an in-memory
projection. The [standalone Explorer branch](https://github.com/affan226655-jpg/MSL-Blockchain/tree/msl-explorer)
contains the serving application without the private ingestion stack.
