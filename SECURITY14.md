# MSL 14 • Traffic protection and monitoring

This release changes HTTP admission and private gateway operations. No validator keys, voting rules, network ID or ledger data changed. No public infrastructure was deployed. The original network remains stopped.

## Default controls

- HTTP requests without a legacy peer key use the normalized socket IP. The legacy authenticated peer and signer paths retain their certificate-bound slots. IPs shared through NAT share a client budget.
- Independent ten-second windows track requests, invalid responses and weighted cost using the existing Rust risk model. High-risk invalid traffic can cause an isolated twenty-second hold. The response includes Retry-After. At most 4,096 source entries are retained. Idle entries expire after thirty seconds. The bounded table can deny new clients while full.
- A client can hold eight requests. A node can hold 32. Expensive routes stop admission once 24 slots are in use, leaving capacity for lightweight work. The socket cap and HTTP timeouts remain in place.
- Peer endpoint quarantine for MSL12_DIRECTORY persists in peer-holds14.json under the original node home. The ten-minute expiry survives restarts. Corrupt state blocks startup. A write failure is flagged on the monitor. These are local holds only. They cannot expel a validator or reduce quorum.
- A READ_ONLY14 file in the node home disables application POST requests, including prepares and checkpoint exports. Remove only this marker after incident review. An existing SAFE flag also blocks POST requests. No web action clears SAFE. This HTTP switch does not stop Comet consensus or replace signer controls. Activating it on multiple nodes can interrupt transfers.

## Operator view

On the node host, use the numeric loopback address and application port (base plus three). For example, http://127.0.0.1:24003/security14 shows a live five-second dashboard and /v14/security provides JSON. Keep both off external proxies. Local users with access to this port can view these counters. The latest sixteen local limit events include timestamp and reason, without IPs or transaction details. Counters and client cooldowns reset at process restart. Membership count is not validator uptime. CPU is cumulative process time. Heap measures Go allocations. The activity score uses existing synthetic training and may be unavailable with insufficient history. No new model was trained.

## Private gateway migration

The updated ops12/edge.conf requires mutual TLS and a private include. Stage the files before replacing an older configuration. Restrict the host firewall to the intended VPN peers and keep the application bound to loopback. Replace the example subnet, DNS name and backend port. Provision server credentials as /etc/msl/edge.crt and edge.key and put the dedicated client CA in peer-ca.pem. Use a separate trust domain for budget clients. Never put credentials in Git.

Use a fresh 32-byte random hex value stored outside the repository in a restricted file readable by the node. Set MSL14_EDGE_TOKEN_FILE to its absolute path. Set /etc/msl/edge-token.conf to one restricted nginx directive using the same value, with the placeholder replaced.

```nginx
proxy_set_header X-MSL-Edge "REPLACE_WITH_RANDOM_VALUE";
```

The gateway overwrites X-MSL-Client with its observed address. The application accepts that metadata only from loopback with a matching token. It ignores X-Forwarded-For. Run nginx -t before a graceful reload. Restart the node for token changes. Align proxy and node tokens to avoid request denial.

For HTTPS committee clients and observer pulls, MSL14_PEER_TLS points to a directory containing ca.pem, tls.crt and tls.key. Use only HTTPS origins with matching certificate names in production. Clients reload the leaf pair on new TLS handshakes. Issuance, CA changes, revocation and nginx certificate reload are operator tasks.

## Optional shared budget

On a private host run the following with an operator-provisioned dedicated TLS directory.

```sh
./msl budget14 /etc/msl/budget-server 10.0.0.12:24443
```

On each participating application node set MSL14_BUDGET=https://budget.internal:24443 and MSL14_BUDGET_TLS=/etc/msl/budget-client with the corresponding private DNS record. Both directories use ca.pem, tls.crt and tls.key. Use distinct client and server identities, a dedicated CA, restrictive permissions and a private firewall. The service requires TLS 1.3 and validated client certificates. It receives source IP and cost for expensive requests. It never needs a signing key. If configured and unavailable, those requests return 503 while light reads can continue. This is a single shared in-memory coordinator. Multiple uncoordinated replicas would have separate counters. No high-availability service or upstream network filtering is included.

## Local verification

The original simulated second-client check changed from 429 to 204. TestClientIsolation14 also drives the normal invalid-request rules, verifies the first client is held and confirms second-client admission and expiry. Other tests cover bounded storage, global and per-client limits, proxy authentication, persistent holds, local dashboard access, read-only mode, and two client connections to the same mutual TLS budget service. Run after building the native library and executable.

```sh
go test -count=1 -v .
go test -race -count=1 -run '14$|TestCrossServer12|TestTrafficControls' .
```

A loopback nginx test used a temporary CA, a local allowlist substitution and an inert HTTP backend. Missing credentials and unauthorized traffic were denied. The bounded sample returned 12 successful and 6 rate-limited responses, followed by recovery. These results measure local controls only. Internet-scale traffic, multiple regions, physical HSMs, independent audit and live validator recovery remain unverified.
