# MSL 4.0 • Validator participation

This is a private experimental network. Anyone with the public network.json can generate a signed application without the provisioning operator's keys. An application requests voting authority for one of six existing seats. There is no open-ended permissionless membership. A candidate operates a remote signer. Transport, block execution and the threshold randomness share remain on the original node. Arrange connectivity with the seat operator before seeking approval.

## Apply

The applicant needs the public network.json in a directory called public. It must match the trusted genesis fingerprint. For the first change, request seat 5 with the following command. Use the loopback address only if the signer and host are on the same machine. For separate machines substitute the reachable private IP and port of the candidate's service, and restrict inbound access to the assigned node.

    umask 077
    ./msl register public 5 127.0.0.1:25400 candidate
    ./msl signer candidate

For subsequent registrations append the current registry digest shown by /consensus after the candidate directory argument. A fresh application prints its digest. Share only candidate/application.json. The signer directory also contains the private voting key, TLS credentials and durable signing state. Never share it. The signing process requires the assigned validator's client certificate and a verified activation history. Before activation it cannot issue accepted votes.

## Approve

Each current operator checks the candidate, seat number, reachability, certificate and host address independently. Compare the digest with the applicant over a trusted channel. The endpoint is an outbound connection destination for the seat's host. Do not approve arbitrary destinations. The command takes the validator directory, voter index, application, reviewed digest and output ballot filename. For a local six-process lab the first operator would run

    ./msl approve lab-data 0 application.json REVIEWED_DIGEST vote0.json

Three other active operators perform the equivalent action on their own systems with their own indices. Each vote carries both current signatures. A durable approval file prevents endorsing another candidate for that registry revision. Do not split approvals between conflicting proposals. There is no ballot expiry or automatic way to resolve a split endorsement. A voter with remote keys needs its protected signer directory through MSL_VOTER_DIR on its signing machine and current verified ledger data. Do not copy remote keys to another host. Operators can abstain.

## Submit and verify

On a connected node, submit at least four distinct ballots for the same application. For example

    ./msl admit lab-data 0 application.json vote0.json vote1.json vote2.json vote3.json

The application is a governance-only block with no coin transfer. Each node verifies proof of key ownership, network binding, previous registry digest, signer uniqueness and both signatures on each approval. Existing validators must also finalize the block. The candidate then signs starting at the next height. The original signing key loses voting authority for that seat. The ledger retains the membership certificates, enabling receipt verification from the original network.json. The registry supports up to 12 rotations in this build. Only voter rotation is governed. Other protocol changes require software upgrades.

Confirm that registry equals the application digest and rotations increased at /consensus. A new signer should record the next height in its sign.state. The integration test TestPublicCandidate exercises rejection at three approvals, activation at four, replay rejection, restart, a new signature and receipt verification.

## Isolation and recovery

Signed equivocation evidence is checked for the same signer, network, parent, height, round and phase. The observing node locally excludes the offending identity, persists evidence and refuses its fresh voting traffic. A conflicting local signature triggers safe mode. Previously certified history still requires verification. Quarantine is a local control, not proof of intent or a global punishment. Use the approval process for a replacement. A suspected compromised transport host must be handled separately. Timeouts rotate leaders, and a later round must carry the highest certified lock reported by its quorum. Progress needs connectivity and sufficient responsive eligible signers. The protocol assumes no more than one Byzantine identity. No formal proof or independent audit has been completed.
