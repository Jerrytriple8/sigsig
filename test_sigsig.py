"""Tests for sigsig."""

import json
import sys
sys.path.insert(0, ".")

from sigsig.calldata import (
    parse_calldata,
    decode_calldata,
    encode_calldata,
    decode_uint,
    decode_address,
    decode_bool,
    parse_sig_types,
)
from sigsig.selectors import selector_from_sig
from sigsig.analyzer import analyze_calldata, summarize_tx


def test_parse_calldata():
    selector, args = parse_calldata("0xa9059cbb" + "a" * 64)
    assert selector == "0xa9059cbb"
    assert len(args) == 32


def test_parse_calldata_no_prefix():
    selector, args = parse_calldata("a9059cbb" + "a" * 64)
    assert selector == "0xa9059cbb"


def test_decode_uint():
    # 1 in uint256
    data = b"\x00" * 31 + b"\x01"
    assert decode_uint(data, 0) == 1

    # 10^18 (1 ETH in wei)
    data = (10**18).to_bytes(32, "big")
    assert decode_uint(data, 0) == 10**18


def test_decode_address():
    # Address right-padded in 32 bytes
    addr_hex = "000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045"
    data = bytes.fromhex(addr_hex)
    assert decode_address(data, 0) == "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"


def test_decode_bool():
    assert decode_bool(b"\x00" * 31 + b"\x01", 0) is True
    assert decode_bool(b"\x00" * 32, 0) is False


def test_parse_sig_types():
    assert parse_sig_types("transfer(address,uint256)") == ["address", "uint256"]
    assert parse_sig_types("approve(address,uint256)") == ["address", "uint256"]
    assert parse_sig_types("name()") == []
    assert parse_sig_types("swap(uint256,uint256,address[],address,uint256)") == [
        "uint256", "uint256", "address[]", "address", "uint256"
    ]


def test_decode_transfer():
    # transfer(0xd8da6bf26964af9d7eed9e03e53415d37aa96045, 1000000000000000000)
    calldata = (
        "0xa9059cbb"
        "000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045"
        "0000000000000000000000000000000000000000000000000de0b6b3a7640000"
    )
    result = decode_calldata(calldata, "transfer(address,uint256)")
    assert result["function"] == "transfer"
    assert result["inputs"][0]["value"] == "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"
    assert result["inputs"][1]["value"] == 10**18


def test_selector_from_sig():
    # transfer(address,uint256) = 0xa9059cbb
    sel = selector_from_sig("transfer(address,uint256)")
    assert sel == "0xa9059cbb"

    # approve(address,uint256) = 0x095ea7b3
    sel = selector_from_sig("approve(address,uint256)")
    assert sel == "0x095ea7b3"


def test_encode_decode_roundtrip():
    sig = "transfer(address,uint256)"
    addr = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"
    amount = 10**18

    encoded = encode_calldata(sig, [addr, amount])
    assert encoded.startswith("0x")

    decoded = decode_calldata(encoded, sig)
    assert decoded["inputs"][0]["value"].lower() == addr.lower()
    assert decoded["inputs"][1]["value"] == amount


def test_encode_decode_bool():
    sig = "setEnabled(bool)"
    encoded = encode_calldata(sig, [True])
    decoded = decode_calldata(encoded, sig)
    assert decoded["inputs"][0]["value"] is True

    encoded = encode_calldata(sig, [False])
    decoded = decode_calldata(encoded, sig)
    assert decoded["inputs"][0]["value"] is False


def test_decode_transfer_selector():
    """Known selector should be 0xa9059cbb."""
    calldata = "0xa9059cbb" + "0" * 128
    selector, _ = parse_calldata(calldata)
    assert selector == "0xa9059cbb"

    result = decode_calldata(calldata, "transfer(address,uint256)")
    assert result["function"] == "transfer"


def test_analyze_raw_words():
    """analyze_calldata should parse raw words even without sig."""
    calldata = (
        "0xa9059cbb"
        "000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045"
        "0000000000000000000000000000000000000000000000000de0b6b3a7640000"
    )
    result = analyze_calldata(calldata, lookup=False)
    assert result["selector"] == "0xa9059cbb"
    assert len(result["raw_words"]) == 2
    assert result["raw_words"][0]["address"] == "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"
    assert result["raw_words"][0]["likely_type"] == "address"
    assert result["raw_words"][1]["uint256"] == 10**18


def test_decode_with_tuple():
    sig = "addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)"
    types = parse_sig_types(sig)
    assert len(types) == 8
    assert types[0] == "address"
    assert types[2] == "uint256"


def test_common_selectors():
    """Verify a few known selectors."""
    known = {
        "transfer(address,uint256)": "0xa9059cbb",
        "approve(address,uint256)": "0x095ea7b3",
        "transferFrom(address,address,uint256)": "0x23b872dd",
        "balanceOf(address)": "0x70a08231",
        "totalSupply()": "0x18160ddd",
        "name()": "0x06fdde03",
        "symbol()": "0x95d89b41",
        "decimals()": "0x313ce567",
    }
    for sig, expected in known.items():
        result = selector_from_sig(sig)
        assert result == expected, f"{sig}: expected {expected}, got {result}"


if __name__ == "__main__":
    tests = [v for k, v in globals().items() if k.startswith("test_") and callable(v)]
    passed = 0
    failed = 0
    for test in tests:
        try:
            test()
            print(f"  PASS  {test.__name__}")
            passed += 1
        except Exception as e:
            print(f"  FAIL  {test.__name__}: {e}")
            failed += 1

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
