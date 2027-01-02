# Network ingress budgets and offline topology preflight

These defensive controls are independent of chain identity, genesis, consensus, validator vote locks and wallet balances.

## HTTP process budgets
Ingress wrappers operate before expensive handlers with a fixed-memory global token bucket and hard non-queuing concurrent-work limit. Client-supplied forwarding headers cannot bypass them. A 429 with Retry-After: 1 is backpressure, not evidence that a previously submitted transaction failed. Do not automatically resubmit uncertain signed transactions.

| Service | TCP sockets | Ordinary concurrent / burst / rate per sec | Event concurrent / burst / rate |
|---|---:|---|---|
| edge41 | 128 | 56 / 128 / 160 | 8 / 8 / 4 |
| proof41 | 64 | 16 / 64 / 64 | none |
| scan40 | 128 | 48 / 128 / 160 | 16 / 16 / 8 |
| paymentapi | 64 | 8 / 32 / 32 | none |

Existing request limits, TLS/proxy policy, fail-closed payment guard, proof verification, and body/read/write timeouts remain in force. The separate event lane keeps long-running streams from exhausting the ordinary handler budget. The payment API leaves capacity in its 16-connection DB pool for background reconciliation/webhooks; this is a reservation intention, not a guarantee about arbitrary database workloads. Use nginx connection/body and client rate policies in front of loopback workers. Global limits depend on capacity per host and do not distinguish individual clients behind a proxy; trusted client-aware limits remain at the actual reverse proxy. A connection cap can itself saturate; clients may time out while sockets are full. These controls do not mitigate upstream link saturation, botnets or network-layer volumetric attacks.

## Offline deployment policy check

Build and run locally (no network I/O or key access):

```sh
go run ./cmd/topology-preflight ./inventory.json
```

Inventory schema: `Network` and `ValidatorPin` (expected public hashes), `Nodes` (array). Every node has `ID,Host,Region,Provider,Role`, with role validator, signer or sentry. Use operator-assigned canonical infrastructure identifiers, not private keys. Validator nodes have `RPC` and `SignerEndpoint` (literal loopback IP:port), `P2P` (literal private IP:port), `Signer` (unique signer ID), `Sentries` (at least two distinct IDs across two regions and providers) and `TunnelMTLS: true`. Signer nodes have `SignerEndpoint` loopback, `TunnelMTLS: true`, `PersistentVoteLock: true`, `HSMRequired: true`; no P2P/RPC. Sentry nodes have routed literal IP:port `P2P`, optional loopback `RPC`, no signing endpoints. No co-location of listed host roles, duplicated P2P endpoints or shared signer assignments.

For every declared host, region and provider, the preflight removes affected nodes and counts a validator as reachable only if it, its paired signer and at least one sentry survive. A strict >2/3 of the declared equal-power set must survive each single-domain loss. A valid configuration exits 0 and prints `configuration_valid_not_deployment_verified`. Failed policy exits 1; malformed input exits 2. It deliberately performs no discovery, network probes, remote signing, firewall inspection, HSM operations or external setup.

The inventory must be populated and independently verified by an operator. Hashes are declarations, not an on-chain validator-set comparison. Genuine geographic/provider independence, private network routing, firewall ACLs, remote signer mutual TLS, hardware token attestation, persistent signing-state custody, monitored failover and external links must still be verified on authorized infrastructure before production. A single-host lab or an example inventory cannot establish any of these. The preflight does not establish that surviving sentries can communicate with one another.

## Local tests

```sh
go test ./internal/admission ./cmd/topology-preflight ./cmd/edge41 ./cmd/proof41 ./cmd/scan40 ./cmd/paymentapi
```

The admission tests use synthetic local HTTP requests, independent streaming and ordinary lanes, a controlled token refill clock, an exception-safe slot release and real loopback socket timeout/recovery. Topology tests use fictitious failure domains and documentation IP addresses. No external testing or deployment occurs.
