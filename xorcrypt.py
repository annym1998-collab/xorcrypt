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


def ts() -> str:
    """Return an [HH:MM:SS] timestamp prefix for status lines."""
    return time.strftime("[%H:%M:%S]")


# A file counts as "escaped text" when its whole content is \xNN / 0xNN
# tokens (optionally separated by commas/whitespace). Anything that is not
# decodable as ASCII is raw binary by definition.
ESCAPED_RE = re.compile(r"^(?:[\s,]*(?:\\x[0-9a-fA-F]{2}|0x[0-9a-fA-F]{2}))+[\s,]*$")


def load_shellcode(path: str) -> bytes:
    """Read shellcode from *path*.

    Accepts two input formats:

    * raw binary  — the file bytes ARE the shellcode
    * escaped text — the file contains tokens like \\x48 or 0x48 and is
      decoded to the corresponding bytes

    The choice is automatic: pure-ASCII files that consist solely of hex
    escape tokens are decoded as escaped text, everything else is treated
    as raw binary (or raw characters, byte for byte).
    """
    with open(path, "rb") as f:
        data = f.read()
    if not data:
        sys.exit(f"{ts()} [!] input file is empty: {path}")

    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return data  # contains non-ASCII bytes -> raw binary

    if ESCAPED_RE.match(text):
        # Pull out every \xNN and 0xNN token and join them into bytes.
        tokens = re.findall(r"\\x([0-9a-fA-F]{2})|0x([0-9a-fA-F]{2})", text)
        return bytes(int(a or b, 16) for a, b in tokens)

    return data  # ASCII but not escaped text -> keep the bytes as they are


def parse_key(key_arg: str) -> bytes:
    """Turn the --key argument into key bytes.

    Accepted forms:

    * hex bytes   : 0x42 | 0x41 0x42 0x43 | 41,42,43 | deadbeef
    * plain string: secret  ->  b"secret" (UTF-8)

    A value is treated as hex only when every token is a valid even-length
    hex string (with optional 0x prefix). Anything else is used verbatim
    as a string key.
    """
    raw = key_arg.strip()
    if not raw:
        sys.exit(f"{ts()} [!] empty key — nothing to XOR with")

    tokens = [t for t in re.split(r"[,\s]+", raw) if t]

    def as_hex(tok: str):
        """Return bytes for a hex token, or None if it is not hex."""
        t = tok.lower()
        if t.startswith("0x"):
            t = t[2:]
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


def fmt_raw(data: bytes) -> str:
    """Hex preview of the encrypted bytes (used for terminal output)."""
    hexes = " ".join(f"{b:02x}" for b in data[:32])
    return hexes + (" ..." if len(data) > 32 else "")


def fmt_python(data: bytes) -> str:
    """Format the encrypted shellcode as a Python bytes literal."""
    joined = ", ".join(f"0x{b:02x}" for b in data)
    return f"shellcode = bytes([{joined}])"


def fmt_c(data: bytes, per_line: int = 12) -> str:
    """Format the encrypted shellcode as a C array (12 bytes per line)."""
    lines = []
    for i in range(0, len(data), per_line):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i:i + per_line])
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
    except OSError as e:
        sys.exit(f"{ts()} [!] cannot read {args.infile}: {e}")

    key = parse_key(args.key)
    encrypted = xor_bytes(shellcode, key)

    if args.format == "raw":
        with open(args.outfile, "wb") as f:
            f.write(encrypted)
        print(f"{ts()} [+] {len(encrypted)} bytes XOR-encrypted with a "
              f"{len(key)}-byte key -> {args.outfile}")
        print(f"{ts()} [*] preview: {fmt_raw(encrypted)}")
    else:
        text = fmt_python(encrypted) if args.format == "python" else fmt_c(encrypted)
        with open(args.outfile, "w") as f:
            f.write(text + "\n")
        print(text)
        print(f"{ts()} [+] {len(encrypted)} bytes -> {args.outfile} "
              f"({args.format} format)")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{ts()} [!] interrupted")
        sys.exit(130)
