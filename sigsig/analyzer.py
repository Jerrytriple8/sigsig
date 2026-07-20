"""High-level calldata analysis: decode without ABI using 4byte lookup + heuristic type inference."""

import re
from typing import Optional
from .calldata import parse_calldata, decode_calldata, parse_sig_types, decode_param, decode_uint, decode_address


# Heuristic: words that look like addresses (top 12 bytes zero, bottom 20 non-zero)
def _looks_like_address(word: bytes) -> bool:
    if len(word) < 32:
        return False
    return word[:12] == b"\x00" * 12 and word[12:] != b"\x00" * 20


def _looks_like_bool(word: bytes) -> bool:
    return word == b"\x00" * 31 + b"\x00" or word == b"\x00" * 31 + b"\x01"


def _guess_type(word: bytes) -> str:
    """Heuristic type guess for a 32-byte word."""
    if _looks_like_address(word):
        return "address"
    if _looks_like_bool(word):
        return "bool"

    val = int.from_bytes(word, "big")
    if val == 0:
        return "uint256"  # could be anything, default
    if val < 2**32:
        return "uint256"  # small number, likely uint
    if val < 2**128:
        return "uint256"
    return "uint256"


def analyze_calldata(raw: str, lookup: bool = True) -> dict:
    """Analyze raw calldata without ABI.

    Tries 4byte.directory lookup first, then falls back to heuristic decoding.

    Args:
        raw: Full calldata hex.
        lookup: Whether to query 4byte.directory.

    Returns:
        Analysis dict with selector, possible signatures, and raw decoded args.
    """
    selector, arg_bytes = parse_calldata(raw)

    sigs = []
    result = {
        "selector": selector,
        "calldata_length": len(arg_bytes) + 4,
        "arg_bytes_length": len(arg_bytes),
        "signatures": [],
        "decoded": None,
        "raw_words": [],
    }

    # 4byte lookup
    if lookup:
        from .selectors import lookup_selector
        sigs = lookup_selector(selector)
        result["signatures"] = sigs

    # Parse raw words
    num_words = len(arg_bytes) // 32
    for i in range(num_words):
        word = arg_bytes[i * 32:(i + 1) * 32]
        if len(word) < 32:
            word = word + b"\x00" * (32 - len(word))

        word_info = {
            "index": i,
            "hex": "0x" + word.hex(),
            "uint256": int.from_bytes(word, "big"),
            "likely_type": _guess_type(word),
        }

        if _looks_like_address(word):
            word_info["address"] = "0x" + word[12:].hex()

        result["raw_words"].append(word_info)

    # If we found a signature, try full decode
    if sigs:
        for sig in sigs:
            try:
                decoded = decode_calldata(raw, sig)
                result["decoded"] = decoded
                result["matched_sig"] = sig
                break
            except Exception:
                continue

    return result


def batch_analyze(calldatas: list[str]) -> list[dict]:
    """Analyze multiple calldata hex strings."""
    results = []
    for raw in calldatas:
        raw = raw.strip()
        if not raw:
            continue
        try:
            results.append(analyze_calldata(raw))
        except Exception as e:
            results.append({"error": str(e), "raw": raw[:66]})
    return results


def summarize_tx(calldata: str, to: Optional[str] = None, value: Optional[int] = None) -> str:
    """One-line human-readable summary of a transaction's calldata.

    Args:
        calldata: Hex calldata.
        to: Target contract address.
        value: ETH value in wei.

    Returns:
        Human-readable summary string.
    """
    try:
        analysis = analyze_calldata(calldata, lookup=True)
    except Exception as e:
        return f"Invalid calldata: {e}"

    parts = []

    if to:
        parts.append(f"to={to}")
    if value and value > 0:
        eth = value / 1e18
        parts.append(f"value={eth:.6f} ETH")

    sel = analysis["selector"]
    sigs = analysis.get("signatures", [])
    decoded = analysis.get("decoded")

    if decoded:
        func = decoded["function"]
        args = ", ".join(
            f"{inp['name']}={_fmt_val(inp['value'])}"
            for inp in decoded["inputs"]
        )
        parts.append(f"{func}({args})")
    elif sigs:
        parts.append(f"selector={sel} sigs=[{', '.join(sigs[:3])}]")
    else:
        parts.append(f"selector={sel} (unknown)")

    return " | ".join(parts)


def _fmt_val(v) -> str:
    """Format a decoded value for display."""
    if isinstance(v, int):
        if v > 10**18:
            return f"{v} ({v/1e18:.4f} ETH)"
        return str(v)
    if isinstance(v, str) and v.startswith("0x") and len(v) == 42:
        return v  # address
    if isinstance(v, bytes):
        return "0x" + v.hex()[:16] + "..." if len(v) > 16 else "0x" + v.hex()
    return str(v)
