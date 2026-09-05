# Deployment checklist

1. Compile with solc 0.8.20 or newer and keep the emitted ABI with the deployment record.
2. Deploy `SignatureVerifier` with the operations address as the constructor owner.
3. Authorize each webhook sender with `setSigner(sender, true)`.
4. Confirm `deploymentChainId()` matches the target chain.
5. Send a small typed payload through `verifyTyped` before enabling live traffic.
6. Check that `verifyAndConsume` advances `lastConsumedNonce` exactly once per nonce.
7. Record the deployment block and domain separator for off-chain signers.

## Operational checks

- Monitor `PayloadVerified` and `NonceConsumed` events for unexpected signer activity.
- Pause the contract with `pause()` if a signer key is suspected to be compromised.
- Rotate signers with `setSigner` and keep old nonces in place.
- Use `getSignerState` to inspect authorization and the last consumed nonce.
- Use `isNonceUsed` when a caller needs a direct nonce lookup.

## Upgrade note

The contract is immutable. A new deployment gets a new domain separator because the verifying contract address changes.
