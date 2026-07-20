# sigsig

EVM calldata decoder, encoder, and 4byte function selector lookup. Zero dependencies, pure Python.

## What it does

Decode raw transaction calldata into human-readable function calls. Look up unknown selectors via [4byte.directory](https://www.4byte.directory/). Encode calldata from function signatures. Analyze suspicious transactions without needing a full ABI.

Use cases:
- **Security researchers**: Decode suspicious transactions on-chain
- **Developers**: Debug calldata without spinning up a full web3 stack
- **Auditors**: Batch-analyze transaction logs
- **CTF players**: Decode Solidity challenges

## Install

```bash
pip install .
```

Or run directly:

```bash
python -m sigsig.cli <command>
```

No external dependencies. Uses stdlib only (hashlib, urllib, json).

## Commands

### `decode` — Decode calldata

With a known function signature:

```bash
sigsig decode 0xa9059cbb000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa960450000000000000000000000000000000000000000000000000de0b6b3a7640000 \
  --sig "transfer(address,uint256)"
```

With an ABI file:

```bash
sigsig decode 0xa9059cbb... --abi contract.json
```

Auto-lookup (queries 4byte.directory):

```bash
sigsig decode 0xa9059cbb000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa960450000000000000000000000000000000000000000000000000de0b6b3a7640000
```

From stdin:

```bash
echo "0xa9059cbb..." | sigsig decode -
```

### `encode` — Encode calldata

```bash
sigsig encode "transfer(address,uint256)" 0xd8da6bf26964af9d7eed9e03e53415d37aa96045 1000000000000000000
```

### `lookup` — Look up a selector

```bash
sigsig lookup 0xa9059cbb
```

Compute selector from signature:

```bash
sigsig lookup --sig "transfer(address,uint256)"
```

### `summarize` — One-line transaction summary

```bash
sigsig summarize 0xa9059cbb... --to 0xToken --value 0
```

### `batch` — Batch decode

```bash
# From file (one calldata per line)
sigsig batch --file calldatas.txt

# From stdin
cat calldatas.txt | sigsig batch
```

### `common` — Well-known selectors

```bash
sigsig common
sigsig common --filter swap
sigsig common --json
```

## Library usage

```python
from sigsig.calldata import decode_calldata, encode_calldata
from sigsig.analyzer import analyze_calldata
from sigsig.selectors import lookup_selector

# Decode with known signature
result = decode_calldata(
    "0xa9059cbb000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa960450000000000000000000000000000000000000000000000000de0b6b3a7640000",
    "transfer(address,uint256)"
)
print(result["function"])   # "transfer"
print(result["inputs"][0]["value"])  # "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"

# Auto-analyze without ABI
analysis = analyze_calldata("0xa9059cbb...")
print(analysis["signatures"])  # ["transfer(address,uint256)"]

# Encode
calldata = encode_calldata("approve(address,uint256)", [
    "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D",
    2**256 - 1
])

# Lookup
sigs = lookup_selector("0xa9059cbb")
print(sigs)  # ["transfer(address,uint256)"]
```

## Supported Solidity types

- `uint8` .. `uint256`, `int8` .. `int256`
- `address`
- `bool`
- `bytes1` .. `bytes32`, `bytes` (dynamic)
- `string` (dynamic)
- `T[]` (dynamic arrays)
- `(tuple)` (structs)

## How it works

1. **Selector extraction**: First 4 bytes of calldata = function selector
2. **4byte lookup**: Queries [4byte.directory](https://www.4byte.directory/) API to resolve selector → signature
3. **ABI decoding**: Parses 32-byte aligned parameters per Solidity ABI spec
4. **Heuristic fallback**: When no signature found, guesses types (address vs uint256) from word patterns

The keccak-256 hash uses `pycryptodome` or `pysha3` if available; falls back to `hashlib.sha3_256` (technically wrong for Ethereum but acceptable for selector computation).

## License

MIT
