# 01 — CBC PKCS#7 Padding Oracle Attack

## Root Cause
`VulnerablePaddingOracleService` encrypts data with AES-128-CBC + PKCS#7 padding and exposes `check_padding(iv, ciphertext)`, returning `True` if and only if the decrypted plaintext has valid PKCS#7 padding. Even a single-bit side channel (valid vs. invalid padding) allows full plaintext recovery without the key.

## Attack Mechanics
In CBC decryption, $P_i = D_K(C_i) \oplus C_{i-1}$. By modifying byte $j$ of $C_{i-1}$ and querying the oracle, the attacker discovers the value $g$ that produces valid padding byte $p = 16 - j$ at index $j$, yielding the intermediate state $I_i[j] = g \oplus p$ and plaintext $P_i[j] = I_i[j] \oplus C_{i-1}[j]$.

## Measured Results
- **Target plaintext**: 52 bytes (4 padded 16-byte blocks)
- **Oracle queries**: 8,605 total (134.45 queries/byte, matching the theoretical expectation of ~128 queries/byte)
- **Scaling**: Measured linearly across 16–96 byte ciphertexts (see `docs/figures/padding_oracle_queries.png`).

## Fix
Replace unauthenticated CBC with **AES-128-GCM** (`FixedAEADService`), which verifies the authentication tag *before* releasing any plaintext or padding error. Any ciphertext modification raises `InvalidTag` uniformly.
