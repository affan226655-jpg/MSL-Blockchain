# MSL 8.0 • Validator testnet

Use a fresh Linux x86-64 directory with Bash, curl, jq, glibc, OpenSSL 3 and standard Linux utilities. Test coins only. The network digest changed. Keep old keys and old data separate. MSL 8 keeps the wallet v6 wire format and Comet chain prefix. This build includes the wallet extension under wallet5/web.

## Quick demo

From the extracted directory run the following. Each test creates a private directory with disposable keys and stops its own processes. Run one at a time.

    chmod +x msl testnet/cometbft testnet/*.sh
    bash testnet/onboard.sh trial-one
    bash testnet/onboard.sh trial-two failover

The first lab checks four to five active validators. The second stops the fourth validator, observes missed votes, obtains three lab endorsements and checks the replacement's consensus public key and votes. Fast mode is bound to the genesis charter. Its minimum observation period is four seconds, with three distinct pulses at least two seconds apart. The fast lab uses disposable operator identifiers. Never use its automatic signers on an independent network.

For an interactive lab follow QUICKSTART.md and supply your portable test wallet address. Open http://127.0.0.1:31003/validators in a browser on that host. The view refreshes every five seconds. It reports governance membership. Comet voting membership changes two blocks after acceptance. Use the private Comet /validators endpoint to confirm activation. Do not publish private RPCs or expose operator keys. Gateway submissions should be restricted, authenticated as appropriate and rate limited.

## Operator onboarding

1. Use testnet/install.sh as in QUICKSTART.md. Set MSL_TOKEN_ENROLL=yes and configure PKCS#11 before installation for token enrollment. Join as a synchronized observer with verified genesis. Keep governance and consensus keys separate. Use one independent operator per seat.
2. Submit a signed pulse with bash testnet/pulse.sh HOME 26659 on a disposable lab. The observer must serve a matching local node. The CLI signs a recent height with the operator key. For offline use, run ./msl pulse7 HOME HEIGHT and paste only its signed JSON into the console. The height must be within the preceding 30 blocks. Capture a new one for each submission. The optional watch-candidate.sh HOME 26659 loop is for disposable test keys only.
3. Standard mode requires at least 29 pulses over seven days, six hours minimum between accepted pulses. A gap over twelve hours resets the streak. Inactive queue entries expire after 24 hours. The 64-slot queue checks registration keys and accounts. Heartbeats show recent operator activity. They cannot prove continuous uptime, independent ownership or possession of a remote HSM.
4. Before review, independently verify the consensus key, operator ownership, previous deployments, provider diversity, HSM evidence and security controls. Agree on a stable opaque 32-byte operator identifier in lowercase hex. Keep supporting records and personal information off-chain. A different identifier can conceal common control. Genesis founders need separate organizational review. Never treat a public registration as sufficient identity verification.
5. Use the current epoch shown in /v7/status. Operators independently sign the same action. For review, replace all uppercase placeholders in the following commands.

       ./msl candidate-id candidate.json
       ./msl endorse HOME candidate.json DIGEST review EPOCH a.vote OPERATOR_ID
       ./msl motion HOME a.vote b.vote c.vote > request.json
       curl -fsS -H 'Content-Type: application/json' --data-binary @request.json http://127.0.0.1:26659/v5/submit

6. More than two thirds of active governance keys must approve. Each accepted governance action advances the epoch and imposes a three-height cooldown. Use new votes and filenames for every action. The highest valid pulse count ranks first, with the registration digest breaking ties. After reviewing the next standby, run the following and combine endorsements as above.

       ./msl endorse HOME candidate.json DIGEST add CURRENT_EPOCH new.vote

7. For a voluntary exit use remove instead of add with the exact existing public registration. Maintain at least four and at most 32 seats. After activation verify the new validator pin independently and update wallets. There is no automatic trust of a changed validator set.

## Incident response

Vote rate is signed votes divided by observed opportunities. A missing sample displays a dash. Comet misconduct evidence sets the score to zero. Review a replacement after at least three consecutive misses spanning fifteen minutes of chain time, or committed evidence. The fast demo reduces that timeout to six seconds. Validate network connectivity and rule out a partition before voting. For a replacement, sign the outgoing registration and the selected standby ID together.

    ./msl endorse HOME old.json OLD_DIGEST swap EPOCH replacement.vote NEXT_STANDBY_ID

Combine and submit as above. The change removes and adds one seat in the same block. A changed standby selection or stale epoch invalidates the proposal. If the chain loses quorum, on-chain replacement cannot proceed. Restore enough original signers safely without duplicating signing keys. Use the monitor in QUICKSTART.md for independent proof checks.

For the current accounting rules see ECONOMY.md. The legacy pending field is unused. Fee credits and scheduled payouts are separate.
