#!/usr/bin/env python3
"""
xorcrypt.py — XOR-encrypt raw shellcode for use in loader chains.

Reads shellcode from a file (raw binary, or C-style escaped text such as
"\\xfc\\x48\\x83\\xe4"), XORs every byte against a repeating key and writes
the result in one of three output formats:

    raw     — binary output (what a loader reads at runtime)
    python  — a Python bytes literal, for quick analysis and testing
    c       — a C array ready to paste into loader source code

XOR is obfuscation, not encryption: it defeats naive signature matching
(strings, YARA, binwalk) but has no cryptographic strength. The decrypting
half lives in the target loader, not here.

Example:
    python3 xorcrypt.py --in raw.bin --out encrypted.bin --key 0x42 --format c
"""

import argparse
import re
import sys
import time


def timestamp() -> str:
    """Return an [HH:MM:SS] timestamp prefix for status lines."""
    return time.strftime("[%H:%M:%S]")


# One hex escape token: \xNN or 0xNN, with the hex digits captured. Shared
# by the escaped-text detection below and the token extraction in
# load_shellcode so the two can never drift apart.
HEX_TOKEN_RE = r"(?:\\x|0x)([0-9a-fA-F]{2})"

# A file counts as "escaped text" when its whole content is \xNN / 0xNN
# tokens (optionally separated by commas/whitespace). Anything that is not
# decodable as ASCII is raw binary by definition.
ESCAPED_RE = re.compile(rf"^(?:[\s,]*(?:{HEX_TOKEN_RE}))+[\s,]*$")

# How many bytes fmt_preview shows in the terminal preview line.
PREVIEW_BYTES = 32


def load_shellcode(path: str) -> bytes:
    """Read shellcode from *path*.

    Accepts two input formats:

    * raw binary  — the file bytes ARE the shellcode
    * escaped text — the file contains tokens like \\x48 or 0x48 and is
      decoded to the corresponding bytes

    The choice is automatic: pure-ASCII files that consist solely of hex
    escape tokens are decoded as escaped text, everything else is treated
    as raw binary (or raw characters, byte for byte).

    Raises:
        ValueError: the file is empty, or it contains a backslash-x
            sequence anywhere but is not fully valid escaped text.
    """
    with open(path, "rb") as f:
        data = f.read()
    if not data:
        raise ValueError(f"input file is empty: {path}")

    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return data  # contains non-ASCII bytes -> raw binary

    if ESCAPED_RE.match(text):
        # Pull out every \xNN and 0xNN token and join them into bytes.
        tokens = re.findall(HEX_TOKEN_RE, text)
        return bytes(int(h, 16) for h in tokens)

    if "\\x" in text:
        # Looks like escaped text was intended, but it does not parse.
        pos = text.index("\\x")
        raise ValueError(f"malformed escape sequence near: {text[pos:pos + 30]}")

    return data  # ASCII but not escaped text -> keep the bytes as they are


def parse_key(key_arg: str) -> bytes:
    """Turn the --key argument into key bytes.

    Accepted forms:

    * hex bytes   : 0x42 | 0x41 0x42 0x43 | 41,42,43 | deadbeef
    * plain string: secret  ->  b"secret" (UTF-8)

    Key precedence: a ``0x``-prefixed token is ALWAYS parsed as hex — if
    what follows is not a valid even-length hex string, ValueError is
    raised. A bare token is treated as hex only when it is a valid
    even-length hex string, and as text otherwise; if any token falls back
    to text, the whole key is used verbatim as a UTF-8 string.

    Raises:
        ValueError: the key is empty, or a ``0x``-prefixed token is not
            valid even-length hex.
    """
    raw = key_arg.strip()
    if not raw:
        raise ValueError("empty key — nothing to XOR with")

    tokens = [t for t in re.split(r"[,\s]+", raw) if t]

    def as_hex(tok: str):
        """Return bytes for a hex token, or None if it is not hex.

        A ``0x`` prefix makes hex parsing mandatory (bad hex raises
        ValueError); bare tokens simply return None so the caller can
        fall back to a string key.
        """
        t = tok.lower()
        if t.startswith("0x"):
            t = t[2:]
            if len(t) % 2 or not re.fullmatch(r"[0-9a-f]+", t):
                raise ValueError(f"invalid hex token: {tok}")
            return bytes.fromhex(t)
        if len(t) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", t):
            return bytes.fromhex(t)
        return None

    hex_parts = [as_hex(t) for t in tokens]
    if hex_parts and all(p is not None for p in hex_parts):
        return b"".join(p for p in hex_parts if p is not None)

    return raw.encode("utf-8")


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR every byte of *data* against *key*, repeating the key as needed."""
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _hex(b: int) -> str:
    """Format one byte as two lowercase hex digits."""
    return f"{b:02x}"


def fmt_preview(data: bytes) -> str:
    """Hex preview of the encrypted bytes (used for terminal output)."""
    hexes = " ".join(_hex(b) for b in data[:PREVIEW_BYTES])
    return hexes + (" ..." if len(data) > PREVIEW_BYTES else "")


def fmt_python(data: bytes) -> str:
    """Format the encrypted shellcode as a Python bytes literal."""
    joined = ", ".join(f"0x{_hex(b)}" for b in data)
    return f"shellcode = bytes([{joined}])"


def fmt_c(data: bytes) -> str:
    """Format the encrypted shellcode as a C array (12 bytes per line)."""
    lines = []
    for i in range(0, len(data), 12):
        chunk = ", ".join(f"0x{_hex(b)}" for b in data[i:i + 12])
        lines.append("    " + chunk)
    return "unsigned char buf[] = {\n" + ",\n".join(lines) + "\n};"


def main() -> None:
    """Parse arguments, encrypt the shellcode and write/show the result."""
    ap = argparse.ArgumentParser(
        description="XOR-encrypt shellcode for loader chains (obfuscation, "
                    "not encryption — decryption happens in the loader).",
        epilog='example: python3 xorcrypt.py --in raw.bin --out enc.bin '
               '--key 0x42 --format c',
    )
    ap.add_argument("--in", dest="infile", required=True,
                    help="input file with shellcode (raw binary or escaped "
                         "\\xNN text)")
    ap.add_argument("--out", dest="outfile", required=True,
                    help="output file (binary for --format raw, text for "
                         "python/c)")
    ap.add_argument("--key", required=True,
                    help="XOR key: hex (0x42, '0x41 0x42', deadbeef) or "
                         "string (secret)")
    ap.add_argument("--format", choices=["raw", "python", "c"], default="raw",
                    help="output format (default: raw)")
    args = ap.parse_args()

    try:
        shellcode = load_shellcode(args.infile)
        key = parse_key(args.key)
    except OSError as e:
        sys.exit(f"{timestamp()} [!] cannot read {args.infile}: {e}")
    except ValueError as e:
        print(f"{timestamp()} [!] {e}", file=sys.stderr)
        sys.exit(2)

    encrypted = xor_bytes(shellcode, key)

    if args.format == "raw":
        with open(args.outfile, "wb") as f:
            f.write(encrypted)
        print(f"{timestamp()} [+] {len(encrypted)} bytes XOR-encrypted with a "
              f"{len(key)}-byte key -> {args.outfile}")
        print(f"{timestamp()} [*] preview: {fmt_preview(encrypted)}")
    else:
        text = fmt_python(encrypted) if args.format == "python" else fmt_c(encrypted)
        with open(args.outfile, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(text)
        print(f"{timestamp()} [+] {len(encrypted)} bytes -> {args.outfile} "
              f"({args.format} format)")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{timestamp()} [!] interrupted")
        sys.exit(130)
