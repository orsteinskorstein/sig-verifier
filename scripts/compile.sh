#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p build
solc --bin --abi SignatureVerifier.sol -o build
printf 'Artifacts written to build\n'
