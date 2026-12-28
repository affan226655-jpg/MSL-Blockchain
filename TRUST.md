# Mythical System Labs 4.0 • testnet only

This build adds a protected remote signer and an offline Android approval companion. It does not upgrade a running network. Do not use real funds. Keep the earlier lab separate. See RESULTS.txt for this build. Earlier throughput numbers in the architecture notes do not measure hardware signing.

## Try the wallet

Use a fresh Linux x86-64 test machine with OpenSSL 3 and glibc. Run the included msl binary or rebuild with make test as in README.md. Keep the executable, wallet machine and backup media trusted.

    umask 077
    export MSL_PASS_FILE="$HOME/msl-lab-pass"
    # Create this private file with a fresh random test passphrase of at least 12 characters.
    ./msl init demo 21000

Install the separately supplied MSL Trust test APK on Android 11 or later with strong biometrics enrolled. It needs no network. Copy its public key over a trusted channel. Run the following with your public key and a new path on separate offline storage.

    ./msl pair demo 1 PUBLIC_KEY /media/offline/msl-recovery

Paste the entire printed MSL31-PAIR line into the app. Check the account and network, confirm with biometrics and return the signature to the waiting terminal within three minutes. Save the recovery file separately. In another terminal run ./msl lab demo and wait for the network. In the original terminal run

    ./msl send demo 0 1 2 15000

Check the sender, destination, network, amount in base units, fee and nonce in the app before signing. Paste the one-time response into the CLI. A queued transfer still needs finality. Check http://127.0.0.1:22000/status before retrying. If the fee or nonce changes, review a fresh request. The web form refuses paired accounts.

For a lost phone or invalidated key, retain the wallet file, password and offline recovery file. Install the app on a new device, verify its public key and run

    ./msl rebind demo 1 NEW_PUBLIC_KEY /media/offline/msl-recovery

The new phone confirms pairing. The old key stops working in this wallet copy. Rebinding retains the recovery file. No wallet seeds travel to Android. This is a local CLI approval policy. Someone controlling the wallet host, its code or a decrypted seed could bypass it. Older wallet copies are outside its control. The chain does not require a phone signature. App certificate pinning, debugger checks and root indicators are local heuristics. The CLI verifies possession of the paired P-256 key, without Google server-side hardware attestation. StrongBox is preferred with a hardware-backed fallback. Device enrollment changes may require reinstallation and recovery.

## Protect validator 0

Use a separate new lab. Follow README.md for a remote signer, setting MSL_REMOTE_0 before init. For token mode also configure MSL_HSM_INDEX=0, MSL_MODULE, MSL_TOKEN and MSL_PIN_FILE before init and the module, token and PIN file at signer startup. Never publish these files. Keep the signer on a separate trusted machine. Use the same network.json. The PKCS#11 interface protects the Ed25519 component only. ML-DSA and TLS secrets still require file protection. One token index per setup is supported.

On a physically inspected Linux validator with Secure Boot enabled, a TPM 2.0 resource manager, SHA-256 PCRs, ECC and accessible owner hierarchy with empty owner authorization, run

    ./msl baseline approved.json

Do not weaken an existing TPM policy to run the demo. Verify the expected boot configuration independently. Transfer the baseline via a trusted channel. This is manual pinning of a restricted TPM key and PCR digest, without manufacturer EK certification or event-log interpretation. A compromised initial enrollment or privileged local administrator is outside the protection boundary. Do not accept a baseline supplied by an unknown applicant.

Each of three operators runs ./msl admin-key NAME on a separate secured computer, retaining the private file and providing only NAME.pub. With the signer stopped, on its host run

    S=lab-data/msl-signer-0
    ./msl enroll "$S" approved.json a.pub b.pub c.pub token
    ./msl trusted-signer "$S"

Use lab in place of token only for an explicitly software-backed signer test. Both profiles require TPM evidence. Start the corresponding validator on the validator host with

    MSL_TPM=1 ./msl node lab-data 0

Run the other five nodes per README.md. Set the environment flag only on enrolled validators. Ordinary labs remain opt-in. Protect the service command, configuration, clock and filesystem against modification. Never run a second signer on a copied directory. The protected profile disables the legacy offline governance approval route for that signer.

Each vote uses a fresh 32-byte challenge bound to a request hash on the mTLS signer. The signer checks the pinned key, signature, nonce and SHA-256 PCRs 0, 2, 4 and 7. Each challenge expires after five seconds and is consumed once. Missing quotes, replay and timeouts deny the request. A mismatched signed measurement or invalid signature on a live matching challenge pauses this signer. Firmware or boot changes may trigger this. Slow hardware may exceed consensus deadlines. The pre-existing Rust traffic classifier uses synthetic examples for rate limiting. It cannot guarantee attack detection.

## Isolate, replace and recover

Pause the signer with ./msl pause "$S" and stop its process. A stopped signer cannot vote. To replace a device or baseline after independent verification, run the optional stage-device command below. Skip it when restoring the same device.

    ./msl stage-device "$S" new-approved.json
    ./msl incident "$S" incident.json

Review the printed policy, signer and proposed policy hashes, incident time and digest independently. Each consenting operator uses their own key on their own computer with the reviewed digest.

    ./msl consent a incident.json DIGEST a.sig
    ./msl consent b incident.json DIGEST b.sig

Bring the signatures back to the stopped signer. Then run

    ./msl unlock "$S" a.sig b.sig
    ./msl trusted-signer "$S"

The old baseline is no longer accepted after replacement. Ordinary resume is denied for protected signers. These are per-signer controls. Pause other nodes separately if necessary. The original six-seat quorum still determines chain progress.

## Rebuild Android

The Java bridge uses Android platform APIs. Go and Rust implement the lab core. From the package root run BUILD_DIR=/absolute/path/to/build bash android/build.sh using a private build folder with android-35/android.jar, Android build tools 35 under android-15, ECJ as ecj.jar, Java 21, zip, your own test.jks and restricted password file pass. Replace PIN in android/Main.java with your own signing certificate SHA-256 in lowercase hex before compiling. The original signing key is excluded. The supplied APK uses the MSL test certificate and a separate package from the older browser launcher.
