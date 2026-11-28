# cryptolock-decrypt

@README.md

## Notes

This is a standalone public repo (separate git history from the workspace
root), published for general reuse. Keep it fully generalized — no
references to specific files, filenames, passwords, or any other context
from the investigation that originally produced it.

The embedded Blowfish tables in `blowfish.py` are the public-domain
reference constants (verified via `self_test()`), not anything extracted
from a specific binary at runtime — this keeps the tool fully
self-contained with no external stub-file dependency.
