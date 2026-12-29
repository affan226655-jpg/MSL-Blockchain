# MSL Pay 36 · Android and browser sandbox

[MSL Pay 36 changes and test instructions](../PAY36.md)

Android 28.1 allows screenshots and screen recording throughout the app, including recovery screens. Avoid capturing or sharing passwords, backups or recovery shares. Device policies can still restrict capture.

MSL Pay upgrades the existing wallet and keeps its encrypted account format, Android package and network verification. The Android client uses the shared WebView UI, Java and Kotlin security bridge and a Go WebAssembly light client. Keep encrypted backups safe before installing. Do not uninstall an existing wallet to resolve a certificate mismatch. Device keys may be lost permanently.

* Start with Create a wallet or Restore a wallet. Profile → Encrypted backup exports one portable account. Restore requires the encrypted backup or two matching shares, plus the original password. Never send this material to support.
* Profile → Network settings configures trusted node origins and independently checked fingerprints. Fresh installs default to the [temporary public sandbox](../TESTNET28.md). Until a proof is verified, balance is unavailable. Send takes a wallet address. MSL ID payments supports names, wallet numbers, India–UAE simulation, escrow and guardian actions. No real currency moves.
* Scan accepts a camera or a QR image. Business displays the active receive address, makes a direct request or accepts an open native MSL invoice JSON from a trusted [v23 backend](../BUSINESS23.md). Only payments below 25 test MSL are supported by the checkout QR. QR fields are untrusted. Verify the merchant, address, exact amount, expiry and network separately. Never paste API keys. The receipt screen counts recent matching incoming credits only. Check the authenticated server order before fulfillment.
* Profile → Validator monitor verifies a signed header and shows the validator count, block height and state root. Watch mode verifies a public address without adding its keys. No validator signing, swaps, NFC, DApp provider, fiat payouts or live stablecoins are included.
* Android with a secure device lock asks for device authentication on startup and after at least 60 seconds in the background. Account signing remains separate. Test hardware behavior on a physical device before relying on it.
* Build the verifier with `bash build-proof.sh` from the repository root. For browser checks run `npm ci --prefix wallet5` and `CHROME=/path/to/chromium node wallet5/pay24.test.cjs`. The Android build script below produces MSL-Pay-24.0.apk. iOS is source only.


Read [Direct payments v22](../P2P22.md) before enrolling recovery. The legacy account instructions below apply to the older Send flow. Rebuild proof.wasm with the node release.

Portable accounts use local P-256 keys in a password-encrypted PKCS#8 backup. The encryption uses AES-GCM and PBKDF2-SHA256 with 600,000 iterations. Passwords are never sent to a node. Use unique high-entropy passwords. Keep the encrypted backup and password separately. Test recovery on a second installation before relying on it. Backup is per account. Clearing storage or uninstalling can permanently lose accounts. No password reset service exists.

The separate device-account option requires a native phone and strong biometric enrollment. Android requests StrongBox when available, with hardware-backed Keystore fallback. iOS uses Secure Enclave and the device Keychain. The web interface stores the public account and a local key reference. These keys cannot be exported through the app. Loss of the device, removal of app data or changing biometric enrollment may make the account unusable. A portable account is not automatically hardware-backed.

## Wallet actions

Create a portable account and save its backup. Tap Receive to see the address QR. Send accepts a typed address or reads an MSL QR from a selected image. Check the full recipient, amount, network and fee before signing. Use Sync to check inclusion. Transfer history shows the selected account's matches among the latest 1,000 network payments. Test coins have no real value.

Use an operator-provided HTTPS origin without a path or trailing query, and confirm the 64-character network ID and validator pin independently. No hosted endpoint comes configured. The Chromium extension also permits loopback HTTP for the Linux test lab. See the core QUICKSTART.md to make a local testnet with your address funded.

## Platform builds

- Chromium desktop, Manifest V3. Extract the extension ZIP, open chrome://extensions, enable Developer mode and select Load unpacked for the folder containing manifest.json. The toolbar button opens a full wallet tab. No injected provider, dApp connection or automatic website access is implemented. The extension requests optional access to the selected HTTPS node.
- Android 11 and later. The supplied APK is signed with a test certificate. The Android bridge loads the packaged web files locally. To rebuild, run KOTLIN_HOME=/path/to/kotlinc KOTLIN_STD=/path/to/kotlin-stdlib-2.0.21.jar BUILD_DIR=/absolute/build bash wallet5/android/build.sh from the core root. The private build directory needs ECJ as ecj.jar, android-35/android.jar, Android build tools 35 in android-15, Java 21, zip and your own test.jks and restricted password file pass. No signing key is distributed.
- iOS 16 and later, source only. On a Mac with Xcode and XcodeGen, run xcodegen generate in the folder containing project.yml, open MSLWallet.xcodeproj and configure a unique bundle identifier and your signing team. Use a real device to validate WebKit storage, network access, file picker, biometrics and Secure Enclave. This target has not been compiled or signed here.

The shared interface uses bundled qrcode and jsQR. See their licenses. The wallet workflow was tested with WebCrypto, a simulated DOM and a running local network. This does not certify mobile devices, WebView behavior, extension installation, app-store approval or real funds safety.

## Version 6 safeguards

Only use a fresh testnet. Confirm both hexadecimal fingerprints from trusted operators outside the wallet API. Pin changes after membership updates require an independent check. Two APIs are optional. Both must supply a valid signed state within two blocks of each other. Stored height and root protect against rollback on this installation. Clearing app storage loses that protection. Proofs age out after 90 seconds. Copy verified proof includes other entries in the same public account bucket.

Send 1 MSL first to check the recipient. Type the last six characters after comparing the whole address with the intended recipient. A daily cap of 100 MSL excludes fees and resets at UTC midnight according to block time. For 25 MSL or more, sign a notice, wait 30 blocks, then enter the same amount and address and sign the release and payment. Check the result with Sync. A smaller confirmed payment advances the nonce and cancels an outstanding notice.

Second signer enrollment is permanent and optional. Losing either signer can lock the funds. Use independent test devices. On the first wallet, enter the second wallet address during a payment under 25 MSL. Copy the approval request to Approve another wallet on the other device. Verify both wallet addresses, network and amount, approve and return the response. The first device signs enrollment and payment. After confirmation all payments need that second signature. Enrollment takes effect only if the first payment includes the binding and co-signature. Verify it before adding test funds.

Backup → Make 3 recovery shares splits an already encrypted portable backup with shamir-secret-sharing 0.0.4. Store each line separately, regenerate shares only as a complete set, and keep the password separate. Restore with any two matching lines and password. Device keys cannot use this method. Android key evidence is an exported certificate chain with a local challenge. Trusted server challenge verification and revocation checks are not implemented.

The Android and iOS interfaces use packaged web views with native Kotlin/Java and Swift cryptographic bridges. Android compilation used Kotlin 2.1.20 in 2.0 language mode. From wallet5 run npm ci and npx esbuild split.js --bundle --minify --outfile=web/shares.js to rebuild the sharing bundle. Build the WASM verifier from the core directory with bash build-proof.sh.
