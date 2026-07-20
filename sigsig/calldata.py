"""Calldata encoding and decoding using ABI definitions."""

import json
import re
from typing import Any, Optional


def parse_calldata(raw: str) -> tuple[str, bytes]:
    """Split raw calldata into selector and arguments.

    Args:
        raw: Hex string (with or without 0x prefix).

    Returns:
        (selector, arg_bytes) where selector is "0x" + 8 hex chars.
    """
    raw = raw.strip()
    if raw.startswith("0x") or raw.startswith("0X"):
        raw = raw[2:]
    raw = raw.replace(" ", "").replace("\n", "")

    if len(raw) < 8:
        raise ValueError(f"Calldata too short: {len(raw)//2} bytes (need >= 4)")

    selector = "0x" + raw[:8]
    args = bytes.fromhex(raw[8:])
    return selector, args


def decode_uint(data: bytes, offset: int) -> int:
    """Decode uint256 from 32-byte word at offset."""
    word = data[offset:offset + 32]
    if len(word) < 32:
        word = word + b"\x00" * (32 - len(word))
    return int.from_bytes(word, "big")


def decode_int(data: bytes, offset: int) -> int:
    """Decode int256 from 32-byte word at offset."""
    val = decode_uint(data, offset)
    if val >= 2**255:
        val -= 2**256
    return val


def decode_address(data: bytes, offset: int) -> str:
    """Decode address (20 bytes, left-padded to 32)."""
    word = data[offset:offset + 32]
    if len(word) < 32:
        word = word + b"\x00" * (32 - len(word))
    return "0x" + word[12:].hex()


def decode_bool(data: bytes, offset: int) -> bool:
    """Decode bool from 32-byte word."""
    return decode_uint(data, offset) != 0


def decode_bytes32(data: bytes, offset: int) -> str:
    """Decode bytes32."""
    word = data[offset:offset + 32]
    if len(word) < 32:
        word = word + b"\x00" * (32 - len(word))
    return "0x" + word.hex()


def decode_bytes(data: bytes, offset: int) -> bytes:
    """Decode dynamic bytes starting at offset (offset points to length word)."""
    length = decode_uint(data, offset)
    return data[offset + 32:offset + 32 + length]


def decode_string(data: bytes, offset: int) -> str:
    """Decode dynamic string starting at offset."""
    raw = decode_bytes(data, offset)
    return raw.decode("utf-8", errors="replace")


def decode_array(data: bytes, offset: int, inner_type: str) -> list:
    """Decode dynamic array at offset."""
    length = decode_uint(data, offset)
    results = []
    base = offset + 32
    for i in range(length):
        val = decode_param(data, base + i * 32, inner_type)
        results.append(val)
    return results


def decode_param(data: bytes, offset: int, typ: str) -> Any:
    """Decode a single parameter of given Solidity type."""
    typ = typ.strip()

    if typ == "uint256" or typ == "uint":
        return decode_uint(data, offset)
    if typ.startswith("uint"):
        bits = int(typ[4:]) if typ[4:] else 256
        return decode_uint(data, offset)  # still 32-byte padded

    if typ == "int256" or typ == "int":
        return decode_int(data, offset)
    if typ.startswith("int"):
        return decode_int(data, offset)

    if typ == "address":
        return decode_address(data, offset)
    if typ == "bool":
        return decode_bool(data, offset)
    if typ == "bytes32":
        return decode_bytes32(data, offset)
    if typ == "bytes":
        return decode_bytes(data, offset).hex()
    if typ == "string":
        return decode_string(data, offset)

    # Fixed-size bytes: bytes1..bytes32
    m = re.match(r"^bytes(\d+)$", typ)
    if m:
        n = int(m.group(1))
        word = data[offset:offset + 32]
        if len(word) < 32:
            word = word + b"\x00" * (32 - len(word))
        return "0x" + word[:n].hex()

    # Dynamic array: type[]
    if typ.endswith("[]"):
        inner = typ[:-2]
        return decode_array(data, offset, inner)

    # Tuple (for struct-like)
    if typ.startswith("(") and typ.endswith(")"):
        inner_types = _split_tuple_types(typ[1:-1])
        return [decode_param(data, offset + i * 32, t) for i, t in enumerate(inner_types)]

    # Fallback: treat as uint256
    return decode_uint(data, offset)


def _split_tuple_types(s: str) -> list[str]:
    """Split tuple inner types, respecting nested parens."""
    parts = []
    depth = 0
    current = ""
    for ch in s:
        if ch == "(":
            depth += 1
            current += ch
        elif ch == ")":
            depth -= 1
            current += ch
        elif ch == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        parts.append(current.strip())
    return parts


def parse_sig_types(sig: str) -> list[str]:
    """Extract parameter types from function signature string.

    Args:
        sig: e.g. "transfer(address,uint256)"

    Returns:
        ["address", "uint256"]
    """
    match = re.match(r"^[^(]+\((.*)\)$", sig.strip())
    if not match:
        return []
    inner = match.group(1).strip()
    if not inner:
        return []
    return _split_tuple_types(inner)


def decode_calldata(raw: str, sig: str) -> dict:
    """Decode calldata given raw hex and function signature.

    Args:
        raw: Full calldata hex (including selector).
        sig: Function signature like "transfer(address,uint256)".

    Returns:
        {
            "function": "transfer",
            "selector": "0x...",
            "inputs": [{"name": "arg0", "type": "address", "value": "0x..."}, ...]
        }
    """
    selector, arg_data = parse_calldata(raw)
    param_types = parse_sig_types(sig)

    func_name = sig.split("(")[0].strip()

    # Determine which are dynamic (need offset pointer)
    dynamic_types = {"bytes", "string"}
    is_dynamic = []
    for t in param_types:
        if t == "bytes" or t == "string" or t.endswith("[]"):
            is_dynamic.append(True)
        else:
            is_dynamic.append(False)

    inputs = []
    static_offset = 0

    for i, typ in enumerate(param_types):
        if is_dynamic[i]:
            # Read offset pointer from static area
            ptr = decode_uint(arg_data, static_offset)
            value = decode_param(arg_data, ptr, typ)
            static_offset += 32
        else:
            value = decode_param(arg_data, static_offset, typ)
            static_offset += 32

        inputs.append({
            "name": f"arg{i}",
            "type": typ,
            "value": value,
        })

    return {
        "function": func_name,
        "selector": selector,
        "inputs": inputs,
    }


def decode_with_abi(raw: str, abi: list[dict]) -> Optional[dict]:
    """Decode calldata using a full ABI JSON.

    Args:
        raw: Full calldata hex.
        abi: Contract ABI (list of function objects).

    Returns:
        Decoded calldata dict or None if no match.
    """
    selector, _ = parse_calldata(raw)

    for entry in abi:
        if entry.get("type") != "function":
            continue

        sig = _abi_to_sig(entry)
        from .selectors import selector_from_sig
        computed = selector_from_sig(sig)

        if computed.lower() == selector.lower():
            result = decode_calldata(raw, sig)

            # Use actual param names from ABI
            params = entry.get("inputs", [])
            for i, inp in enumerate(result["inputs"]):
                if i < len(params):
                    inp["name"] = params[i].get("name", inp["name"])

            return result

    return None


def _abi_to_sig(entry: dict) -> str:
    """Convert ABI function entry to signature string."""
    name = entry["name"]
    params = entry.get("inputs", [])
    types = [_type_str(p) for p in params]
    return f"{name}({','.join(types)})"


def _type_str(param: dict) -> str:
    """Get type string from ABI parameter, handling tuples."""
    typ = param.get("type", "uint256")
    if typ == "tuple":
        components = param.get("components", [])
        inner = ",".join(_type_str(c) for c in components)
        return f"({inner})"
    if typ == "tuple[]":
        components = param.get("components", [])
        inner = ",".join(_type_str(c) for c in components)
        return f"({inner})[]"
    return typ


def encode_calldata(sig: str, values: list[Any]) -> str:
    """Encode calldata from function signature and values.

    Args:
        sig: Function signature like "transfer(address,uint256)".
        values: List of parameter values.

    Returns:
        Full calldata hex string.
    """
    from .selectors import selector_from_sig, _keccak256

    param_types = parse_sig_types(sig)
    if len(values) != len(param_types):
        raise ValueError(f"Expected {len(param_types)} values, got {len(values)}")

    # Compute selector
    sel = _keccak256(sig.encode()).hex()[:8]

    # Encode parameters
    static_parts = []
    dynamic_parts = []
    dynamic_offset = len(param_types) * 32

    for i, (typ, val) in enumerate(zip(param_types, values)):
        encoded = encode_param(typ, val)

        if _is_dynamic_type(typ):
            # Static part is offset pointer
            static_parts.append(dynamic_offset.to_bytes(32, "big"))
            dynamic_parts.append(encoded)
            dynamic_offset += len(encoded)
        else:
            static_parts.append(encoded)

    result = bytes.fromhex(sel)
    for part in static_parts:
        result += part
    for part in dynamic_parts:
        result += part

    return "0x" + result.hex()


def _is_dynamic_type(typ: str) -> bool:
    return typ in ("bytes", "string") or typ.endswith("[]")


def encode_param(typ: str, value: Any) -> bytes:
    """Encode a single parameter to 32+ bytes."""
    typ = typ.strip()

    if typ in ("uint256", "uint") or typ.startswith("uint"):
        return int(value).to_bytes(32, "big")

    if typ in ("int256", "int") or typ.startswith("int"):
        v = int(value)
        if v < 0:
            v += 2**256
        return v.to_bytes(32, "big")

    if typ == "address":
        addr = value.lower().replace("0x", "")
        addr = addr.zfill(40)
        return b"\x00" * 12 + bytes.fromhex(addr)

    if typ == "bool":
        return (1 if value else 0).to_bytes(32, "big")

    if typ == "bytes32":
        v = value.replace("0x", "") if isinstance(value, str) else value.hex()
        return bytes.fromhex(v.ljust(64, "0"))[:32]

    if typ == "string":
        raw = value.encode("utf-8") if isinstance(value, str) else value
        length = len(raw).to_bytes(32, "big")
        padded = raw + b"\x00" * ((32 - len(raw) % 32) % 32)
        return length + padded

    if typ == "bytes":
        raw = bytes.fromhex(value.replace("0x", "")) if isinstance(value, str) else value
        length = len(raw).to_bytes(32, "big")
        padded = raw + b"\x00" * ((32 - len(raw) % 32) % 32)
        return length + padded

    m = re.match(r"^bytes(\d+)$", typ)
    if m:
        n = int(m.group(1))
        v = value.replace("0x", "") if isinstance(value, str) else value.hex()
        return bytes.fromhex(v.ljust(64, "0"))[:32].ljust(32, b"\x00")

    raise ValueError(f"Unsupported type: {typ}")
