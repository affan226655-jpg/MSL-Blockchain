# MSL Pay 36 · testnet

Install the signed update over your existing MSL Pay app. Do not uninstall or clear storage for a device account. This wallet uses the same network pins and local account format as 28.3. No validator or ledger changes are required.

- **Home** shows the account, recent recipients and payments. Send accepts a p5 address, registered MSL ID or wallet number. IDs use the existing signed profile flow. A saved recipient with verified prior outgoing history may skip the address suffix for a small standard transfer. Recent repeats, new destinations, large transfers and second signers keep extra checks. Verify the recipient before authorizing. Device signing uses Android biometrics. Portable accounts still require their password.
- **Wallet** has assets, accounts, test coins and network settings. **Profile** has wallet renaming, alerts, recovery, MSL ID registration and advanced controls. Do not share private backups, recovery shares, or credentials.
- **Collect payments** generates a 15-minute test payment QR below 25 MSL. The optional customer label stays on screen. This code pre-fills the wallet address and amount. It does not reserve funds, enforce single use or identify a unique order. Check the payer and payment ID against signed history. Mark verified incoming receipts as sales to create a local collection report. Reports use the date of recording and are local to this browser or installation. The developer checkout retains authenticated backend invoice workflows.
- **History** opens confirmed payment details. Android supports PDF creation and system sharing. Browser clients use print and sharing or copy. Receipt time is the time of generation. A shared receipt is not proof of settlement. Verify history separately.
- Foreground alerts are opt-in. The selected account is checked in the main tabs and business screen on the default testnet. Android sound depends on system settings and notification permission. Offline mode cannot confirm a transfer. Never resend an uncertain payment without checking signed history first.

## Verification

Build proof.wasm using the existing repository build instructions. Run the mobile regression suite with CHROME pointing to Chromium and playwright-core installed, using node wallet5/pay24.test.cjs. The suite includes offline rejection and synthetic wallet history. A running validator network and physical Android device are needed for live settlement, hardware authentication, notification and PDF export checks.
