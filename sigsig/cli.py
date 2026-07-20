"""CLI interface for sigsig."""

import argparse
import json
import sys
from typing import Optional


def cmd_decode(args):
    """Decode calldata using signature or ABI."""
    from .calldata import decode_calldata, decode_with_abi
    from .analyzer import analyze_calldata, summarize_tx

    raw = _read_input(args.calldata)

    if args.abi:
        abi = _load_abi(args.abi)
        result = decode_with_abi(raw, abi)
        if result:
            print(json.dumps(result, indent=2, default=str))
        else:
            print("No matching function found in ABI", file=sys.stderr)
            sys.exit(1)
    elif args.sig:
        result = decode_calldata(raw, args.sig)
        print(json.dumps(result, indent=2, default=str))
    else:
        result = analyze_calldata(raw, lookup=True)
        print(json.dumps(result, indent=2, default=str))


def cmd_encode(args):
    """Encode calldata from signature and values."""
    from .calldata import encode_calldata

    values = _parse_values(args.values)
    result = encode_calldata(args.sig, values)
    print(result)


def cmd_lookup(args):
    """Look up function selector."""
    from .selectors import resolve_selector, selector_from_sig

    if args.sig:
        sel = selector_from_sig(args.sig)
        result = {
            "signature": args.sig,
            "selector": sel,
        }
        print(json.dumps(result, indent=2))
    else:
        result = resolve_selector(args.selector)
        print(json.dumps(result, indent=2))


def cmd_summarize(args):
    """One-line summary of calldata."""
    from .analyzer import summarize_tx

    raw = _read_input(args.calldata)
    summary = summarize_tx(raw, to=args.to, value=int(args.value) if args.value else None)
    print(summary)


def cmd_batch(args):
    """Batch decode multiple calldatas."""
    from .analyzer import batch_analyze

    inputs = []
    if args.file:
        with open(args.file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    inputs.append(line)
    else:
        # Read from stdin
        for line in sys.stdin:
            line = line.strip()
            if line and not line.startswith("#"):
                inputs.append(line)

    results = batch_analyze(inputs)
    print(json.dumps(results, indent=2, default=str))


def cmd_common(args):
    """List well-known function selectors."""
    WELL_KNOWN = {
        "0x095ea7b3": "approve(address,uint256)",
        "0xa9059cbb": "transfer(address,uint256)",
        "0x23b872dd": "transferFrom(address,address,uint256)",
        "0x70a08231": "balanceOf(address)",
        "0x18160ddd": "totalSupply()",
        "0x06fdde03": "name()",
        "0x95d89b41": "symbol()",
        "0x313ce567": "decimals()",
        "0xdd62ed3e": "allowance(address,address)",
        "0x3644e515": "DOMAIN_SEPARATOR()",
        "0xd505accf": "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
        "0x2e1a7d4d": "withdraw(uint256)",
        "0xd0e30db0": "deposit()",
        "0x1249c58b": "mint()",
        "0xa0712d68": "mint(uint256)",
        "0x40c10f19": "mint(address,uint256)",
        "0x42966c68": "burn(uint256)",
        "0x79cc6790": "burn(address,uint256)",
        "0x38ed1739": "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
        "0x7ff36ab5": "swapExactETHForTokens(uint256,address[],address,uint256)",
        "0x18cbafe5": "swapExactTokensForETH(uint256,uint256,address[],address,uint256)",
        "0xfb3bdb41": "swapETHForExactTokens(uint256,address[],address,uint256)",
        "0x5c11d795": "swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)",
        "0x8803dbee": "swapTokensForExactTokens(uint256,uint256,address[],address,uint256)",
        "0x0902f1ac": "getReserves()",
        "0x6a627842": "mint(address)",
        "0xbaa2abde": "removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)",
        "0x2195995c": "removeLiquidityETHWithPermit(address,uint256,uint256,uint256,address,uint256,bool,uint8,bytes32,bytes32)",
        "0xe8e33700": "addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)",
        "0xf305d719": "addLiquidityETH(address,uint256,uint256,uint256,address,uint256)",
        "0x5ae401dc": "multicall(uint256,bytes[])",
        "0x1f0464d": "performMulticall(bytes[])",
        "0x00000000": "fallback()",
    }

    if args.filter:
        filt = args.filter.lower()
        filtered = {k: v for k, v in WELL_KNOWN.items() if filt in v.lower() or filt in k.lower()}
    else:
        filtered = WELL_KNOWN

    if args.json:
        print(json.dumps(filtered, indent=2))
    else:
        for sel, sig in sorted(filtered.items(), key=lambda x: x[1]):
            print(f"  {sel}  {sig}")


def _read_input(val: str) -> str:
    """Read calldata from arg or stdin marker."""
    if val == "-":
        return sys.stdin.read().strip()
    return val.strip()


def _load_abi(path: str) -> list:
    """Load ABI from file."""
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, dict) and "abi" in data:
        return data["abi"]
    return data


def _parse_values(raw: list[str]) -> list:
    """Parse CLI value strings into Python types."""
    values = []
    for v in raw:
        v = v.strip()
        if v.startswith("0x") and len(v) == 42:
            values.append(v)  # address
        elif v.startswith("0x"):
            values.append(v)  # hex bytes
        elif v.lower() in ("true", "false"):
            values.append(v.lower() == "true")
        else:
            try:
                values.append(int(v))
            except ValueError:
                try:
                    values.append(float(v))
                except ValueError:
                    values.append(v)
    return values


def main():
    parser = argparse.ArgumentParser(
        prog="sigsig",
        description="EVM calldata decoder, encoder, and selector lookup",
    )
    sub = parser.add_subparsers(dest="command")

    # decode
    p = sub.add_parser("decode", help="Decode calldata")
    p.add_argument("calldata", help="Hex calldata (or '-' for stdin)")
    p.add_argument("--sig", "-s", help="Function signature, e.g. transfer(address,uint256)")
    p.add_argument("--abi", "-a", help="Path to ABI JSON file")

    # encode
    p = sub.add_parser("encode", help="Encode calldata")
    p.add_argument("sig", help="Function signature")
    p.add_argument("values", nargs="+", help="Parameter values")

    # lookup
    p = sub.add_parser("lookup", help="Look up function selector")
    p.add_argument("selector", nargs="?", help="4-byte selector (0x...)")
    p.add_argument("--sig", "-s", help="Compute selector from signature")

    # summarize
    p = sub.add_parser("summarize", aliases=["sum"], help="One-line calldata summary")
    p.add_argument("calldata", help="Hex calldata (or '-' for stdin)")
    p.add_argument("--to", help="Target contract address")
    p.add_argument("--value", help="ETH value in wei")

    # batch
    p = sub.add_parser("batch", help="Batch decode multiple calldatas")
    p.add_argument("--file", "-f", help="File with one calldata per line (or stdin)")

    # common
    p = sub.add_parser("common", help="List well-known function selectors")
    p.add_argument("--filter", "-f", help="Filter by name")
    p.add_argument("--json", "-j", action="store_true", help="JSON output")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    dispatch = {
        "decode": cmd_decode,
        "encode": cmd_encode,
        "lookup": cmd_lookup,
        "summarize": cmd_summarize,
        "sum": cmd_summarize,
        "batch": cmd_batch,
        "common": cmd_common,
    }

    dispatch[args.command](args)


if __name__ == "__main__":
    main()
