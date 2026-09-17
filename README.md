# sig-verifier

A small Solidity contract for checking ECDSA signatures over typed webhook payloads. It keeps per-signer nonce state, supports authorized signer rotation, and exposes view helpers for preflight checks.

Compile the contract with any solc 0.8.20 or newer compiler:

```sh
./scripts/compile.sh
```

The main entry points are `verify`, `verifyTyped`, and `verifyAndConsume`. Use the view variants for dry runs and the consume variant when a nonce must be spent.
