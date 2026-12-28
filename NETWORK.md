# MSL 4.0 • Go peer network

This build runs six registered identities. Use a new **test** network and test funds only. Use fresh v4.0 identities and storage. Mesh mode supports independently installed peers. All peers on a network should use the same transport mode. No public validators or hosted servers are included.

## Try the network on one Linux computer

Install the build tools listed in README.md. In the unpacked folder run

    make test
    umask 077
    export MSL_PASS_FILE="$(mktemp)"
    openssl rand -hex 24 > "$MSL_PASS_FILE"
    ./msl mesh-init demo
    ./msl lab demo

Keep the passphrase file private. Losing it loses these demo wallets. For a second terminal, copy the path printed by echo "$MSL_PASS_FILE" before starting the lab and export the same variable there. Open http://127.0.0.1:22005/consensus and inspect network. Node 5 starts with only two seeds, discovers advertised nodes 2 and 3 and has no inbound P2P listener. From the second terminal run

    ./msl send demo 5 1 2 15000

This signs a 15000-unit test transfer locally from wallet 1 to wallet 2 and submits it through node 5. Queued means pending. Check http://127.0.0.1:22005/ and the block fingerprint on a second peer before retrying. Mesh dashboards do not accept wallet passwords. The original localhost browser signing lab remains available via the separate init procedure in README.md.

## Separate servers

1. Provision once in a private workspace with a fresh password file using ./msl init fleet. Do not run lab on the provisioning copy. Keep the original identities offline. Do not run two copies of one identity. All servers must share this exact network.json. Do not generate a new network per server.
2. Prepare a JSON configuration for each machine. The sample files use documentation-only addresses. Replace them with the reachable IPs of your servers. Configure two reachable seeds for redundancy. Seeds can be hostnames with ports or literal IPv4 or bracketed IPv6 addresses. Advertise and Listen use literal IPs and ports. Only expose the selected peer TCP listener to intended peers. The wallet, signing CLI and HTTP status API stay on loopback. Do not forward wallet ports publicly.
3. On the provisioning computer, create one sensitive directory per identity. Use the node ID as the final directory name. Each bundle contains that node's transport identity, local voting key if configured, secret beacon share, local mesh settings, and the public network file. It excludes wallets and remote signer keys. Only fresh, stopped node directories are eligible.

       mkdir -m 700 bundles
       ./msl bundle fleet 0 seed0.json bundles/0
       ./msl bundle fleet 1 seed1.json bundles/1
       ./msl bundle fleet 2 outbound.json bundles/2

   Repeat for 3, 4 and 5 with outbound.json or their individual configs. Copy only the matching bundle to each server using a private authenticated channel. The original files still hold sensitive keys. Protect them against duplication. For remote signing, provision the corresponding signer separately per README.md.
4. On each Linux server, build from the source ZIP under a dedicated, unprivileged account. Use make install-user to install the binary and systemd user template. Put the matching bundle at ~/.local/share/msl/2 for node 2 with directory permissions 0700 and files 0600. Use the actual ID throughout. With a systemd user session run

       systemctl --user daemon-reload
       systemctl --user enable --now msl@2.service
       systemctl --user status msl@2.service

   Hosts without systemd can run ~/.local/bin/msl node ~/.local/share/msl/2 2 in a supervisor. Service persistence after logout depends on the host user manager. The template does not provision a server, change firewalls or enable user lingering.
5. Confirm all nodes have the same genesis fingerprint at height zero. For default ports use http://127.0.0.1:22002/consensus on node 2. To sign on the original wallet computer, forward the matching loopback port through an authenticated private connection. For example, use ssh -N -L 127.0.0.1:22002:127.0.0.1:22002 operator@YOUR_HOST then ./msl send fleet 2 1 2 15000 in another terminal with the original passphrase file set. Only signed transfers leave the wallet computer.

## Routing and recovery

* Seed lookup starts discovery. Registered peers exchange five-minute Ed25519-signed addresses scoped to the genesis hash. Keep clocks synchronized. Duplicate, expired and forged announcements are ignored. Private or loopback advertisements require an explicit Allow CIDR on both the publisher and receiving peers. This setting adds trusted ranges. Configured seeds are explicit administrator choices. To change an endpoint, edit node-ID/mesh.json and restart that node. Preserve its complete state.
* A node with no Listen address opens outbound TLS sessions. Peers can send requests in either direction over multiplexed streams. If both peers are behind NAT, each needs a connection to a shared reachable peer with Relay enabled. Relays only connect registered identities over existing sessions, one hop maximum. Inner mutual TLS authenticates the endpoints. This is outbound and relay-based NAT traversal. No UDP hole punching, router changes or automatic public address detection are performed.
* network.direct lists session IDs. signedContacts lists unexpired advertisements. relayedStreams counts streams forwarded here. reconnections counts restored sessions. syncedBlocks counts blocks applied from others during this process. Counters reset at restart.
* Nodes poll for certified successors, up to eight per reply within the size limit. Each block must pass both signature certificates, parent, transaction, state and fee checks. A 3–3 partition cannot finalize with the required four signatures. A fresh round can resume after connectivity returns. A node at least 64 blocks behind a certified checkpoint can install it and verify the suffix. There is no automatic rollback of finalized history. Mesh rounds use an 8-second timer and a 2.2-second RPC timeout. Long delays or missing routes can stall consensus. The in-memory transaction queue is not a durable delivery guarantee.
* TestMesh creates six distinct directories and Linux processes. It cuts TCP links between two groups, heals them, checks agreement, isolates one process for two more blocks and verifies catch-up. These are single-host tests. Actual cross-country latency, ISP NATs, public routing and production security have not been validated.
