# xorcrypt — Shellcode XOR Encryptor

A small Python CLI tool that obfuscates raw shellcode with a repeating XOR
key and outputs the result in loader-friendly formats. It is the first stage
of a typical payload chain: **this tool encrypts, the target loader
decrypts and executes.**

> XOR here is *obfuscation, not encryption*. It breaks naive signature
> matching (antivirus signatures, `strings`, simple YARA rules, binwalk
> scanning) but has no cryptographic strength. The decrypting half lives in
> the loader, not in this tool.

## Features

- Reads shellcode from a file — **raw binary** (`raw.bin`) or **escaped
  text** (`\xfc\x48\x83\xe4...`) — detected automatically
- XOR key: **single byte**, **multi-byte** or an **arbitrary string**
- Output formats: `raw` (binary), `python` (bytes literal), `c` (C array)
- Clean errors, timestamps, no dependencies (Python stdlib only)

## Usage

```text
python3 xorcrypt.py --in FILE --out FILE --key KEY [--format {raw,python,c}]
```

| Flag       | Description                                                        |
| ---------- | ------------------------------------------------------------------ |
| `--in`     | Input file with the shellcode (raw binary or escaped `\xNN` text)  |
| `--out`    | Output file (binary for `--format raw`, text for `python`/`c`)     |
| `--key`    | XOR key — hex (`0x42`, `0x41 0x42`, `deadbeef`) or string (`secret`) |
| `--format` | Output format: `raw` (default), `python` or `c`                    |

Key precedence: a `0x`-prefixed key is always parsed as hex (invalid hex
is an error); a bare token that is even-length pure hex (e.g. `deadbeef`)
is treated as hex bytes, and anything else as a UTF-8 string.

## Examples

Encrypt a raw shellcode file with the single byte `0x42` into a C array:

```bash
python3 xorcrypt.py --in raw.bin --out encrypted.bin --key 0x42 --format c
```

```c
unsigned char buf[] = {
    0x0a, 0x73, 0xbd, 0x0a, 0x73, 0x82, 0xf2, 0x7e, 0x4d, 0x47
};
```

Paste `buf[]` straight into the loader source, XOR each byte with `0x42`
at runtime, and execute.

String key, Python output:

```bash
python3 xorcrypt.py --in raw.bin --out enc_py.txt --key secret --format python
```

```python
shellcode = bytes([0x3b, 0x54, 0x9c, 0x3a, 0x54, 0xb4, 0xc3, 0x59, 0x6c, 0x77])
```

Multi-byte hex key, raw binary output (what the loader would embed/read):

```bash
python3 xorcrypt.py --in raw.bin --out encrypted.bin --key "0x41 0x42 0x43" --format raw
# [HH:MM:SS] [+] 10 bytes XOR-encrypted with a 3-byte key -> encrypted.bin
# [HH:MM:SS] [*] preview: 09 73 bc 09 73 83 f1 7e 4c 44
```

Escaped-text input works too — the loader-side bytes stay identical:

```bash
# double backslashes so the file really contains literal \xNN text
printf '\\x48\\x31\\xff\\x48\\x31\\xc0\\xb0\\x3c\\x0f\\x05' > shellcode.txt
python3 xorcrypt.py --in shellcode.txt --out encrypted.bin --key 0x42 --format raw
```

## How the XOR works

Every plaintext byte is XOR-ed against a key byte that repeats over the
whole payload:

```text
cipher[i] = plain[i] XOR key[i % len(key)]
```

XOR is self-inverse: applying the *same* key again restores the original
(`cipher[i] XOR key[i] == plain[i]`). That is exactly why the loader only
needs the key — no second tool required. A multi-byte key avoids the
classic weakness of single-byte XOR, where a repeated 256-entry brute
force immediately reveals structured content.

## Disclaimer

This tool is a coursework exercise in an authorized school lab. It exists
to demonstrate how obfuscation defeats *simple* signature detection and to
provide clean test data for loader development. Do not use it against
systems you do not own or have explicit written permission to test.
