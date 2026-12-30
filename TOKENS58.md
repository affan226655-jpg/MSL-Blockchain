# Native MSL fees and token templates

This is an opt-in testnet upgrade on the existing network. Build matching nodes, mirrors and Studio first. Use the existing policy process with active PoES, adaptive capacity and VM50, then Native58. Dynamic58 is optional. Confirm native58 and the expected network hash via msl_network before signing. No genesis reset or key migration is required. The templates are unaudited.

## Fees

Every VM transaction consumes native MSL from the sender or a sponsor. The default price floor is 1 gwei of MSL per gas unit. Dynamic58 increases the floor linearly to 3 gwei at full prior utilization. Studio supports a custom price and a local maximum gas cost check before handing the transaction to the wallet. Check the final wallet quote. The cap excludes transaction value and any token transfer charge.

The RPC supports eth_sendRawTransaction, one-off msl_sendSponsored and msl_sendWithPlan(raw, sponsor). To sponsor a user, sign the msl_planData payload to 0x0803 from the sponsor account. The plan covers any eligible user call, including reverted execution. Limit it to a trusted user. Maximums are 30 days, 1 MSL total, 0.003 MSL per transaction, 10,000 calls, 300,000 gas per call and 10 gwei per gas unit. Maximum cost must fit the budget. Actual gas is charged. Funds stay in the sponsor account and must be available at execution. Query msl_plan, replace the plan to renew, or set all three limits to zero to revoke. There is no automatic renewal or token conversion.

## Studio

Connect an EVM wallet to the matching test network. Select token creation, choose a profile, enter name, ticker, precision, initial supply and permissions, simulate and review before signing. Template creation sends 10 test MSL to 0x0802, or 1 for MSL-721, plus gas. This price applies only to these templates. Custom bytecode is separate.

- MSL-20, MSL-30 rewards, MSL-40 payments and MSL-50 issuer assets share ERC-20 logic. Profiles do not implement redemption, price stability or proof of reserves.
- MSL-721 starts with one collectible. MSL-1155 supports multiple IDs. Use zero decimals for both.
- The cap limits lifetime issuance. Burning never restores mint capacity. Optional issuer charges on fungible transfers range from zero to 500 basis points in the asset itself. This is separate from network gas.
- The optional reviewer must approve each mint, freeze, unfreeze, pause or resume action before the owner executes it. Both roles are permanent. Loss of either key can lock administration.
- The logo field records a SHA-256 digest. Host metadata separately. No image is automatically published.

Use msl_createToken, msl_tokenAction and msl_approveAction for unsigned payloads. API supply and action quantities are decimal strings in base units. Check msl_tokens and msl_scanToken by contract address. Only matching direct template deployments after activation enter this registry. Duplicate labels, issuer controls and unknown code require review. Liquidity is unverified. A registry match is not an audit.

MSL Pay offers a read-only balance lookup using a trusted Studio origin, EVM owner, contract and item ID. That server sees the public addresses and supplies the result. Verify the network and contract independently. Use Studio for transactions. Scan exposes /v1/registry and /v1/registry/{contract} from the mirror.

## Rebuild and test

From mslvm/templates run `npm install --no-save --package-lock=false solc@0.8.30 @openzeppelin/contracts@5.4.0` and `node compile.cjs`. Compare tokens.json before release. See the OpenZeppelin license in evm12. From the project root with native build dependencies installed, run `make libengine.a`, `go test ./...` and `node studio50.test.cjs`.
