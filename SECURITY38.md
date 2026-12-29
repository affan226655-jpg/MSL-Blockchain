# Core 38 • Validator protection and private committee rehearsal

Scope is the existing MSL application. No new genesis, live enrollment, release key, signing change on deployed machines or validator set switch. The v37 PoES accounting, Rust arithmetic and CometBFT voting rules remain in effect. Coordinate upgrades before governance enables new fields. Older programs can reject proposals or derive different application hashes.

## Monitoring

GET /v38/monitor reports node-local observations after successful database commits. A 64-observation rolling window resets on restart, roster change or incomplete vote coverage. Allow 32 observations for warmup. The commit in a block refers to the preceding vote round. The endpoint reports the application height.

* unexpected_misses uses an online beta-binomial predictor. The prior is Beta(1,1). Earlier observations in the window update the miss probability. At least three misses in the latest eight and a predictive upper tail below 0.01 raise a flag. Score is the tail probability under this model.
* correlated_misses requires at least four joint misses and a binary correlation coefficient of at least 0.8, reported as the score. Compare these pairs against reviewed owner commitments and the existing local poes-signals report. Network disruptions can produce identical patterns. Neither score measures guilt or authorizes punishment. Tests use simulated histories. Field calibration, independent observations, multiple-comparison controls and alert delivery are outstanding.

## Admission

Governance can opt in using PoPolicy.Reviewers with Keys (3–16 distinct base64 Ed25519 public keys sorted by decoded bytes) and Required (strictly above two thirds, up to all). Use a separate reviewer group. Policy changes use the [existing approval and delay](POES37.md). Once enabled this field cannot be removed through another proposal. Reviewer rotation remains possible. Test reviewer availability and secure backups before scheduling.

For a review, add or replacement, use an Admission38 JSON file. Sequence is the active policy sequence. Candidate is the incoming founder digest, Owner is the reviewed ownership commitment, Identity is a distinct stable entity commitment, From and Until are inclusive heights at most 4096 apart. Do not put personal identifiers in these fields. Use independent verification and a consistent private registry for commitments. Generate the review bytes with `msl admission-message FILE NETWORK`. Reviewers sign decoded bytes externally. Votes contains Key and Signature pairs in base64. Append the completed file path to the existing endorse command after its normal arguments, then combine the admin votes via motion. Both groups must approve. Removal needs no admission. Review again at promotion if the original authorization expired.

Applications reject duplicate reviewer keys, conflicting owner or identity commitments, wrong domain and expired proofs. The software cannot establish real-world ownership by itself. Existing members are not retroactively identity checked. Pre-existing standbys must supply approvals when joining. Independent enrollment, revocation processes and reviewer independence audits remain operator responsibilities.

## Signing

PKCS#11 creation and remote signer startup require a token-generated, private, signing, sensitive, always-sensitive, never-extractable and currently nonextractable token key. Missing attributes fail closed. MSL_PIN_FILE must be a nonempty owner-only regular file up to 4096 bytes, with no final symlink. Use hardware6 for hardware-required operation. The separate software mode remote6 is still supported. Test driver compatibility before rollout. SoftHSM exercises the interface only. Physical hardware provenance, multi-host fencing, threshold signing and recovery drills remain unverified.

## Shadow committee only

Use the signed historical fixture and NET and PIN from POES37.md. Never use signing keys for shadow work.

1. Run `msl shadow38 evidence/block140.json "$NET" "$PIN"` to verify the full checkpoint first and independently sample its signing seats. The sample contains floor(2N/3)+1 distinct seats drawn with the OS random source. SampleQuorum refers to that sample only.
2. Each participant and the coordinator separately run `msl shadow-key38 NEW_PRIVATE_FILE`. Exchange only the printed public keys over an authenticated channel. Pin one trusted roster file with Network, Height, Checkpoint (preflight appHash), Coordinator (public key) and Participants (account to public key). Use the exact verified account list for the record.
3. Run `msl shadow-invite38 RECORD NETWORK PIN ROSTER COORDINATOR_PRIVATE NEW_PACKET`. This is a separate draw. Distribute the same complete packet to everyone. Each account has a fixed 105-byte NaCl box envelope including its nonce. Standbys receive envelopes too.
4. Each recipient runs `msl shadow-open38 RECORD NETWORK PIN ROSTER LOCAL_PRIVATE PACKET ACCOUNT`. Only the local assignment is printed. Keep it private.

The coordinator knows the selection and can redraw or equivocate. Pin one roster and packet per rehearsal. Account names are visible. There is no distributed randomness beacon, private election proof, replay prevention across repeated rehearsals at the same checkpoint, or independent finality. This tool sends no votes. Live activation requires a separate safety design and independent audit.

## Verification

Run go test -count=1 ./... and go vet ./... with the repository toolchain. The disposable-token test is opt-in with MSL_TEST_TOKEN=yes and a dedicated throwaway SoftHSM installation. Never run it against a production token. Coverage includes governance activation and persistence, missing and repeated signatures, identity reuse, stale approvals, detector warmup and reset, historical signature checks, envelope tampering, wrong keys and PIN file permissions.
