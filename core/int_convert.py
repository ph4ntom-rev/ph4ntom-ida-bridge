"""Deterministic integer/byte/float conversions for LLM agents (no IDA, no network).

LLMs routinely mis-convert two's complement, endianness and IEEE-754 bit
patterns. ``convert_values`` returns every common representation of each input
so an agent can copy exact values instead of computing them.
"""

from __future__ import annotations

import json
import math
import re
import struct
from typing import Any, Dict, List, Optional, Union

MAX_VALUES = 256
MAX_BITS = 128
_WIDTHS = (1, 2, 4, 8, 16)
_BYTE_SEQ = re.compile(r"^(?:[0-9a-fA-F]{2})(?:[\s:,-]+[0-9a-fA-F]{2})+$")
_ESCAPED = re.compile(r"^(?:\\x[0-9a-fA-F]{2})+$")
_FLOAT = re.compile(r"^[+-]?(?:\d+\.\d*|\.\d+|\d+(?:\.\d*)?[eE][+-]?\d+|inf|infinity|nan)$", re.IGNORECASE)

Value = Union[int, float, str]


def _signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _float_repr(value: float) -> Union[float, str]:
    return value if math.isfinite(value) else repr(value)


def _ascii(data: bytes) -> str:
    return "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in data)


def _natural_width(unsigned: int) -> int:
    for width in _WIDTHS:
        if unsigned < (1 << (8 * width)):
            return width
    raise ValueError(f"Value exceeds {MAX_BITS} bits")


def _parse(raw: Value) -> Dict[str, Any]:
    """Return {'kind': 'int'|'bytes'|'float', ...} for one input."""
    if isinstance(raw, bool):
        raise ValueError("Booleans are not numbers here; pass 0 or 1")
    if isinstance(raw, int):
        return {"kind": "int", "value": raw}
    if isinstance(raw, float):
        return {"kind": "float", "value": raw}
    if not isinstance(raw, str):
        raise ValueError(f"Unsupported input type {type(raw).__name__}")
    text = raw.strip().replace("_", "")
    if not text or len(text) > 512:
        raise ValueError("Input must be a non-empty string of at most 512 characters")
    if _ESCAPED.match(text):
        return {"kind": "bytes", "value": bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", text))}
    if _BYTE_SEQ.match(text):
        return {"kind": "bytes", "value": bytes(int(h, 16) for h in re.split(r"[\s:,-]+", text))}
    sign = -1 if text.startswith("-") else 1
    body = text[1:] if text[0] in "+-" else text
    low = body.lower()
    try:
        if low.startswith("0x"):
            return {"kind": "int", "value": sign * int(low[2:], 16)}
        if low.startswith("0b") and re.fullmatch(r"0b[01]+", low):
            return {"kind": "int", "value": sign * int(low[2:], 2)}
        if low.startswith("0o") and re.fullmatch(r"0o[0-7]+", low):
            return {"kind": "int", "value": sign * int(low[2:], 8)}
        if low.endswith("h") and re.fullmatch(r"[0-9a-f]+h", low):
            return {"kind": "int", "value": sign * int(low[:-1], 16)}
        if re.fullmatch(r"\d+", low):
            return {"kind": "int", "value": sign * int(low, 10)}
        if re.fullmatch(r"\d+(?:\.\d*)?e[+-]?\d+", low):
            # '1e5' is a float literal; say so explicitly because it is also valid hex (0x1e5).
            return {"kind": "float", "value": float(text), "assumed": "float exponent (use 0x1e5 for hex)"}
        if re.fullmatch(r"[0-9a-f]+", low):
            return {"kind": "int", "value": sign * int(low, 16), "assumed": "hex (contains a-f digits)"}
    except ValueError:
        pass
    if _FLOAT.match(text):
        return {"kind": "float", "value": float(text)}
    raise ValueError(f"Cannot parse '{raw}': use 0x.. hex, decimal, 0b.., 0o.., 'NNh', "
                     "a float, or bytes like 'de ad be ef'")


def _int_record(value: int, size: Optional[int]) -> Dict[str, Any]:
    if value < 0:
        if value < -(1 << (MAX_BITS - 1)):
            raise ValueError(f"Value is below -2^{MAX_BITS - 1}")
        width = size or (8 if value >= -(1 << 63) else 16)
        unsigned = value & ((1 << (8 * width)) - 1)
        if _signed(unsigned, 8 * width) != value:
            raise ValueError(f"{value} does not fit in {width} byte(s)")
    else:
        if value >= (1 << MAX_BITS):
            raise ValueError(f"Value exceeds {MAX_BITS} bits")
        width = size or _natural_width(value)
        if value >= (1 << (8 * width)):
            raise ValueError(f"{hex(value)} does not fit in {width} byte(s)")
        unsigned = value
    le = unsigned.to_bytes(width, "little")
    be = unsigned.to_bytes(width, "big")
    low32, low64 = unsigned & 0xFFFFFFFF, unsigned & 0xFFFFFFFFFFFFFFFF
    record: Dict[str, Any] = {
        "width_bytes": width,
        "hex": hex(unsigned),
        "unsigned_dec": unsigned,
        "signed_8": _signed(unsigned, 8),
        "signed_16": _signed(unsigned, 16),
        "signed_32": _signed(unsigned, 32),
        "signed_64": _signed(unsigned, 64),
        "le_bytes_hex": le.hex(" "),
        "be_bytes_hex": be.hex(" "),
        "ascii_preview": _ascii(le),
        "ascii_preview_be": _ascii(be),
        "binary": "0b" + format(unsigned, f"0{8 * width}b"),
        "float32": _float_repr(struct.unpack("<f", low32.to_bytes(4, "little"))[0]),
        "float64": _float_repr(struct.unpack("<d", low64.to_bytes(8, "little"))[0]),
    }
    if width == 16:
        record["signed_128"] = _signed(unsigned, 128)
    return record


def convert_one(raw: Value, size: Optional[int] = None) -> Dict[str, Any]:
    if isinstance(size, bool) or (size is not None and size not in _WIDTHS):
        raise ValueError(f"size must be one of {', '.join(map(str, _WIDTHS))} (bytes)")
    parsed = _parse(raw)
    kind = parsed["kind"]
    if kind == "float":
        number = parsed["value"]
        f32 = struct.pack("<f", number) if math.isfinite(number) and abs(number) <= 3.4028234663852886e38 \
            else struct.pack("<f", number if not math.isfinite(number) else math.copysign(math.inf, number))
        f64 = struct.pack("<d", number)
        return {
            "input": _float_repr(raw) if isinstance(raw, float) else raw, "kind": "float",
            "value": _float_repr(number),
            "float32_hex": "0x" + f32[::-1].hex(), "float32_le_bytes_hex": f32.hex(" "),
            "float32_roundtrip": _float_repr(struct.unpack("<f", f32)[0]),
            "float64_hex": "0x" + f64[::-1].hex(), "float64_le_bytes_hex": f64.hex(" "),
            "truncated_int": int(number) if math.isfinite(number) else None,
            **({"assumed": parsed["assumed"]} if "assumed" in parsed else {}),
        }
    if kind == "bytes":
        data: bytes = parsed["value"]
        if len(data) > MAX_BITS // 8:
            raise ValueError(f"At most {MAX_BITS // 8} bytes are supported")
        if size is not None and size < len(data):
            raise ValueError(f"size={size} is smaller than the {len(data)} input bytes")
        width = size or next(w for w in _WIDTHS if w >= len(data))
        padded_le = data + bytes(width - len(data))
        value_le = int.from_bytes(padded_le, "little")
        value_be = int.from_bytes(data, "big")
        record = _int_record(value_le, width)
        record.update({"input": raw, "kind": "bytes", "memory_bytes_hex": data.hex(" "), "interpretation":
                       "little-endian memory order (x86/ARM LE)",
                       "big_endian_value": {"hex": hex(value_be), "unsigned_dec": value_be}})
        return record
    record = _int_record(parsed["value"], size)
    record = {"input": raw, "kind": "int", **record}
    if "assumed" in parsed:
        record["assumed"] = parsed["assumed"]
    return record


def convert_values(values: Union[Value, List[Value]], size: Optional[int] = None) -> Dict[str, Any]:
    """Convert one value or a list; per-item errors never abort the batch."""
    if isinstance(values, str) and values.strip().startswith("["):
        try:
            values = json.loads(values)
        except ValueError as exc:
            raise ValueError(f"values looks like a JSON array but does not parse: {exc}") from exc
    items = values if isinstance(values, list) else [values]
    if not 1 <= len(items) <= MAX_VALUES:
        raise ValueError(f"Provide 1 to {MAX_VALUES} values")
    if isinstance(size, bool):
        raise ValueError(f"size must be one of {', '.join(map(str, _WIDTHS))} (bytes)")
    if size == 0:
        size = None
    elif size is not None and size not in _WIDTHS:
        raise ValueError(f"size must be one of {', '.join(map(str, _WIDTHS))} (bytes)")
    results = []
    for raw in items:
        try:
            results.append(convert_one(raw, size))
        except (ValueError, OverflowError, struct.error) as exc:
            results.append({"input": raw if isinstance(raw, (int, float, str)) else repr(raw), "error": str(exc)})
    return {"results": results, "count": len(results),
            "errors": sum(1 for item in results if "error" in item)}
