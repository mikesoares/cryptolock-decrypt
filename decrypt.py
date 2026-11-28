#!/usr/bin/env python3
"""
cryptolock-decrypt
===================

Recovery tool for files protected by "Crypto-Lock", an obscure ~2006-era
shareware self-decrypting-archive (SDA) tool. If you have an old
Crypto-Lock-protected .exe and have lost (or are brute-forcing) the
password, this reconstructs the original file without needing to run the
untrusted Windows binary at all -- everything here was derived from static
analysis of the stub's own embedded tables and header layout.

How Crypto-Lock files are built (reverse-engineered, not documented
anywhere we could find):

  * The compiled stub (a VB6 executable) embeds the standard Blowfish
    P-array and S-boxes verbatim -- i.e. it uses plain, unmodified
    Blowfish, not a custom cipher.
  * Right after the stub's last resolved API-name string ("SetFocus"),
    Crypto-Lock appends its own header:
        u32              (format tag, constant across builds seen so far)
        u32              (constant)
        3 bytes + 1 byte  (a payload-type flag: plain file vs. an exe to
                            relaunch after decryption)
        1 byte            NAMELEN
        NAMELEN bytes     original filename (ASCII)
        ...               ciphertext to EOF
  * The key is `password + SHA1(password)` when the password is <= 36
    bytes (this is exactly Blowfish's maximum key length: 36 + 20 = 56
    bytes), encrypted with Blowfish in CBC mode. The first 8 bytes of the
    ciphertext region serve as the IV.
  * The plaintext recovered from CBC decryption is itself compressed with
    JCALG1 (Jeremy Collake's compressor, used in PECompact; Crypto-Lock's
    own changelog credits it by name). See jcalg1.py.
  * Some builds insert a few extra padding/metadata bytes between the
    stored filename and the real IV. This tool scans a configurable range
    of "skip" offsets (default 0-64) rather than assuming a fixed layout.

None of the above was derived by running the original Windows executable;
it comes entirely from reading the stub's own embedded constant tables and
diffing header bytes across several unlocked files.

Usage:
    # Single candidate password
    python3 decrypt.py locked.exe --password "mypassword" --out recovered

    # Try every line of a wordlist
    python3 decrypt.py locked.exe --wordlist candidates.txt --out recovered

This is a recovery tool for files you have the right to decrypt (your own
old backups, abandoned personal archives, etc). It is not intended, and
should not be used, to access files you don't have authorization to open.
"""
import argparse
import hashlib
import sys
from pathlib import Path

from blowfish import Blowfish, self_test, cbc_decrypt
from jcalg1 import jcalg1_decompress

MARKER = b"SetFocus\x00\x00"


def parse_header(data: bytes):
    """Locate the Crypto-Lock header and return (original_name, ciphertext_region)."""
    idx = data.find(MARKER)
    if idx == -1:
        raise ValueError("Crypto-Lock marker not found -- is this really a Crypto-Lock file?")
    off = idx + len(MARKER)
    namelen = data[off + 12]
    name_start = off + 13
    name = data[name_start:name_start + namelen]
    ciphertext_region = data[name_start + namelen:]
    return name, ciphertext_region


def printable_score(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if 0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D))
    return good / len(data)


def try_password(ciphertext_region: bytes, password: bytes, max_skip: int, prefix_len: int):
    """Try one password across skip offsets and both word-endianness
    conventions. Returns (skip, endian, decompressed_bytes) on success, or
    None. `prefix_len` limits how much ciphertext gets decrypted during the
    scan -- CBC only needs a handful of blocks to validate a candidate, so
    this keeps the search fast even on multi-megabyte payloads. Call again
    with the winning (skip, endian) and no prefix limit to recover the
    full file.
    """
    sha1 = hashlib.sha1(password).digest()
    key = password + sha1 if len(password) <= 36 else password

    for skip in range(0, max_skip + 1):
        region = ciphertext_region[skip:skip + 8 + prefix_len]
        if len(region) < 16:
            continue
        iv, ct = region[:8], region[8:]
        for endian in ("big", "little"):
            bf = Blowfish(key)
            pt = cbc_decrypt(bf, ct, iv, endian=endian)
            decomp, err = jcalg1_decompress(pt, max_out=prefix_len + 4096)
            if err is None and decomp and len(decomp) >= 4 and printable_score(decomp[:64]) > 0.85:
                return skip, endian, key
    return None


def recover_full(ciphertext_region: bytes, key: bytes, skip: int, endian: str):
    region = ciphertext_region[skip:]
    iv, ct = region[:8], region[8:]
    bf = Blowfish(key)
    pt = cbc_decrypt(bf, ct, iv, endian=endian)
    decomp, err = jcalg1_decompress(pt, max_out=len(pt) * 20 + 4096)
    return decomp, err


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="the Crypto-Lock-protected .exe")
    ap.add_argument("--password", help="a single password to try")
    ap.add_argument("--wordlist", help="a file with one password candidate per line")
    ap.add_argument("--out", default=".", help="directory to write the recovered file into (default: cwd)")
    ap.add_argument("--max-skip", type=int, default=64, help="max header-padding bytes to scan for (default 64)")
    ap.add_argument("--scan-prefix", type=int, default=4096,
                     help="bytes of ciphertext to decrypt per candidate during the scan (default 4096)")
    args = ap.parse_args()

    if not args.password and not args.wordlist:
        ap.error("pass --password or --wordlist")

    self_test()

    data = Path(args.target).read_bytes()
    name, ciphertext_region = parse_header(data)
    print(f"[*] embedded original filename: {name!r}")
    print(f"[*] ciphertext region: {len(ciphertext_region)} bytes")

    candidates = [args.password] if args.password else [
        line.rstrip("\n\r") for line in Path(args.wordlist).read_text(errors="surrogateescape").splitlines()
        if line.strip()
    ]

    for i, pw in enumerate(candidates):
        pw_bytes = pw.encode("utf-8", "surrogateescape")
        hit = try_password(ciphertext_region, pw_bytes, args.max_skip, args.scan_prefix)
        if hit:
            skip, endian, key = hit
            print(f"[+] password found: {pw!r} (skip={skip} endian={endian})")
            decomp, err = recover_full(ciphertext_region, key, skip, endian)
            if err:
                print(f"[!] decompression stopped early ({err}); writing what was recovered.")
            out_name = name.decode("latin-1", "replace") or "recovered.bin"
            out_path = Path(args.out) / out_name
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(decomp)
            print(f"[+] wrote {len(decomp)} bytes to {out_path}")
            return 0
        if len(candidates) > 1:
            print(f"    tried {i + 1}/{len(candidates)}: {pw!r} -- no match", file=sys.stderr)

    print("[-] no candidate password worked.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
