# TODOs

## Backlog

- [ ] **[Robustness]** Confirm the `password + SHA1(password)` key derivation against more Crypto-Lock builds; fall back to trying alternate KDFs (raw password, truncated SHA-1/MD5 variants) if a future file doesn't match within the default skip range.
- [ ] **[Feature]** Support payloads where the decompressed output is itself an executable to relaunch, rather than always treating the result as a file to save (the header's payload-type flag already distinguishes these two cases but isn't acted on yet).
