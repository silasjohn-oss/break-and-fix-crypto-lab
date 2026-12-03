# 03 — SHA-256 Hash Length Extension Attack

## Root Cause
`VulnerableSecretPrefixMACService` authenticates messages using `SHA-256(secret || message)`. Because SHA-256 uses the Merkle-Damgard construction, the 32-byte digest *is* the internal compression state after processing the padded input.

## Attack Mechanics
Given `(message, mac)` and the secret length (16 bytes), the attacker:
1. Computes the Merkle-Damgard padding `glue = sha256_md_pad(16 + len(message))`.
2. Unpacks `mac` into 8 big-endian 32-bit words to initialize the SHA-256 state.
3. Continues compressing `b"&role=admin"` with final length `16 + len(message) + len(glue) + len(b"&role=admin")`.

## Measured Results
- Forged `(message || glue || b"&role=admin", forged_mac)` passed `verify()` on `VulnerableSecretPrefixMACService`.
- The same attack failed on `FixedHMACService`.

## Fix
Use **HMAC-SHA256** (`hmac.new(secret, message, hashlib.sha256)`), whose nested `H(K_opad || H(K_ipad || m))` construction prevents state-continuation attacks.
