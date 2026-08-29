# Gas and storage notes

The verifier keeps a small amount of state per signer:

- `authorizedSigners` stores the allow-list flag.
- `lastConsumedNonce` stores the highest nonce spent by each signer.
- `_usedNonces` stores a boolean for each spent nonce.
- `totalConsumed` is a global counter for monitoring.

`verify` and `verifyTyped` are view functions, so they do not spend a nonce and can be called from off-chain preflight checks. `verifyAndConsume` writes one boolean and one nonce value per successful call.

## Batch helpers

`batchVerify` and `batchVerifyTyped` loop over inputs and return one boolean per item. They revert on empty input or mismatched array lengths, which keeps the ABI predictable for callers.

## Practical limits

Keep batches small enough to fit the block gas limit. The contract does not cap batch length because limits differ between chains. For webhook processing, ten to fifty items per batch is usually comfortable.

## Storage layout

The nonce mappings are append-only for nonce history. Removing a signer does not erase past nonces, so a signer that is later re-authorized cannot replay an old payload.
