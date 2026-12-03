# 02 — CBC Bit-Flipping Attack

## Root Cause
`VulnerableCBCProfileService` sanitizes `;` and `=` in `userdata` and encrypts the session string using unauthenticated AES-128-CBC. Because CBC provides confidentiality without integrity, an attacker can flip bits in ciphertext block $C_{i-1}$ to induce controlled XOR changes in plaintext block $P_i$.

## Attack Mechanics
The prefix `comment1=cooking%20MCs;userdata=` is exactly 32 bytes (2 blocks). Supplying 16 `'A'` bytes places `'A' * 16` in block 2. XORing block 1 (`ct[16:32]`) with `b"A"*16 ^ b"AAAA;admin=true;"` scrambles block 1's plaintext but deterministically transforms block 2 into `AAAA;admin=true;`, bypassing the input sanitizer.

## Measured Results
- `VulnerableCBCProfileService.is_admin(iv, forged_ct)` returned `True`.
- `FixedAEADService.is_admin(...)` rejected the tampered ciphertext with `InvalidTag`.

## Fix
Use authenticated encryption (**AES-128-GCM** with domain-separated AAD `profile-v1`). Any bit flip invalidates the GHASH authentication tag.
