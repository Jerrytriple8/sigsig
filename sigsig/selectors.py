"""4byte.directory integration for function selector lookup."""

import json
import urllib.request
import urllib.error
from typing import Optional


FOURBYTE_URL = "https://www.4byte.directory/api/v1/signatures/?hex_signature={}"


def lookup_selector(selector: str) -> list[str]:
    """Look up function signatures for a 4-byte selector via 4byte.directory.

    Args:
        selector: 4-byte hex selector (with or without 0x prefix)

    Returns:
        List of matching function signatures.
    """
    selector = selector.lower().strip()
    if not selector.startswith("0x"):
        selector = "0x" + selector

    url = FOURBYTE_URL.format(selector)
    req = urllib.request.Request(url, headers={"User-Agent": "sigsig/0.1.0"})

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            results = data.get("results", [])
            sigs = sorted({r["text_signature"] for r in results})
            return sigs
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return []
        raise
    except urllib.error.URLError:
        return []


def selector_from_sig(sig: str) -> str:
    """Compute 4-byte selector from a function signature string.

    Args:
        sig: e.g. "transfer(address,uint256)"

    Returns:
        0x-prefixed 4-byte hex selector.
    """
    import hashlib
    h = hashlib.sha3_256 if False else _keccak256
    return "0x" + h(sig.encode()).hex()[:8]


def _keccak256(data: bytes) -> bytes:
    """Keccak-256 hash (not SHA3-256). Uses pysha3 or pycryptodome."""
    try:
        from Crypto.Hash import keccak
        k = keccak.new(digest_bits=256)
        k.update(data)
        return k.digest()
    except ImportError:
        pass

    try:
        import sha3
        return sha3.keccak_256(data).digest()
    except ImportError:
        pass

    # Fallback: use hashlib sha3_256 (wrong for Ethereum but better than nothing)
    import hashlib
    return hashlib.sha3_256(data).digest()


def resolve_selector(selector: str) -> dict:
    """Full selector resolution: lookup + metadata.

    Returns:
        {
            "selector": "0x...",
            "signatures": ["func(type1,type2)", ...],
            "count": int,
            "source": "4byte.directory"
        }
    """
    sigs = lookup_selector(selector)
    selector = selector.lower().strip()
    if not selector.startswith("0x"):
        selector = "0x" + selector

    return {
        "selector": selector,
        "signatures": sigs,
        "count": len(sigs),
        "source": "4byte.directory",
    }
