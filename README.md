# cryptolock-decrypt

Recovery tool for files protected by **Crypto-Lock**, an obscure mid-2000s
shareware self-decrypting-archive (SDA) tool. If you've got an old
`.exe` built with it and have lost the password, or just want to brute-force
a wordlist against it, this reconstructs the original file — entirely
through static analysis, without ever running the untrusted Windows binary.

## Background

Crypto-Lock let you wrap a file (or another .exe) into a password-protected,
self-decrypting executable. The tool and its format aren't documented
anywhere we could find, so everything below was reverse-engineered by
reading the compiled stub's own embedded tables and header bytes — no
disassembler, no execution of the original binary.

- The stub (a VB6 executable) embeds the **standard, unmodified Blowfish**
  P-array and S-boxes. This was confirmed by extracting the tables at their
  observed offsets and checking them against the well-known Blowfish
  all-zero-key test vector.
- Immediately after the stub's last resolved API-name string (`SetFocus`),
  Crypto-Lock appends its own header: a couple of constant tag words, a
  payload-type flag (plain file vs. an executable to relaunch after
  decryption), a filename length byte, and the original filename itself.
  The ciphertext follows.
- The key is `password + SHA1(password)` (only when the password is ≤ 36
  bytes — not coincidentally, that's exactly Blowfish's max key length:
  36 + 20 = 56 bytes), with Blowfish in CBC mode. The first 8 bytes of the
  ciphertext region are the IV.
- The CBC plaintext is itself compressed with **JCALG1**, a compressor by
  Jeremy Collake (used in PECompact) — Crypto-Lock's own changelog credits
  it by name.
- Some builds insert a few extra bytes between the stored filename and the
  real IV, so this tool scans a configurable range of header "skip" offsets
  rather than assuming one fixed layout.

## Tech Stack

| Layer | Technology |
|---|---|
| Language | Python 3 (standard library only, no dependencies) |

## Requirements

- Python 3.8+

## Project Structure

```
cryptolock-decrypt/
  decrypt.py    # CLI entry point: header parsing, password search, recovery
  blowfish.py   # Self-contained Blowfish implementation (standard tables)
  jcalg1.py     # JCALG1 decompressor
```

## Usage

```bash
# Try a single password
python3 decrypt.py locked.exe --password "mypassword" --out ./recovered

# Brute-force a wordlist (one candidate per line)
python3 decrypt.py locked.exe --wordlist candidates.txt --out ./recovered
```

On success, the tool writes the recovered file under its original embedded
filename into `--out`. Useful flags:

- `--max-skip N` — widen the header-padding search range (default 64 bytes)
  if a build you're targeting isn't found within the default range.
- `--scan-prefix N` — bytes of ciphertext decrypted per candidate during the
  search (default 4096). Keeps large wordlist runs fast; the full file is
  only decrypted in full once the right password is found.

## Screenshots

The original Crypto-Lock tool's actual UI (run under Wine, for reference —
not required to use this tool):

| Password prompt | Unlocked |
|---|---|
| ![Crypto-Lock password prompt](screenshots/password-prompt.png) | ![Crypto-Lock unlocked dialog](screenshots/unlocked.png) |

## Credits

- **JCALG1** is Jeremy Collake's compression algorithm. The decompressor in
  `jcalg1.py` was reimplemented from the public algorithm description in
  [binary-refinery](https://github.com/binref/refinery) (`refinery/units/compression/jcalg.py`,
  `refinery/lib/decompression.py`), an MIT-licensed malware-analysis toolkit.
- The Blowfish reference tables are Bruce Schneier's public-domain
  constants, derived from the hexadecimal digits of pi.

## Disclaimer

This is a recovery tool for files you have the right to decrypt — your own
old backups, abandoned personal archives, and so on. It is not intended for,
and should not be used for, accessing files you don't have authorization to
open.

## License

MIT — see [LICENSE](LICENSE).
