# 04 — AES-CTR and AES-GCM Nonce Reuse (Forbidden Attack)

## Root Cause
Both AES-CTR and AES-GCM derive a keystream $S = E_K(\text{nonce} \parallel \text{counter})$ and XOR it with plaintext. In addition, AES-GCM computes its authentication tag as $T = \text{GHASH}(H, A, C) \oplus E_K(J_0)$ over $\mathbb{F}_{2^{128}}$, where $J_0 = \text{nonce} \parallel 0^{31} 1$. Reusing a nonce repeats both the keystream and the blinding mask $E_K(J_0)$.

## Attack Mechanics
1. **CTR Keystream Recovery**: Given $(P_1, C_1)$ and $C_2$ under the same nonce, $P_2 = C_2 \oplus (C_1 \oplus P_1)$.
2. **GCM Forbidden Attack**: Subtracting two tags from the same nonce cancels $E_K(J_0)$:
   $$(T_1 \oplus T_2) + \text{GHASH}(H, A_1, C_1) \oplus \text{GHASH}(H, A_2, C_2) = 0 \in \mathbb{F}_{2^{128}}[H]$$
   We solve this polynomial using Cantor-Zassenhaus root-finding in $\mathbb{F}_{2^{128}}$ to recover the GHASH key $H$, recover $E_K(J_0)$, and forge a valid `(ciphertext, tag)` for an arbitrary target plaintext and AAD.

## Measured Results
- **CTR**: Recovered exact `m2` from `(m1, c1, c2)`.
- **GCM**: Recovered `H = 0x2ca4b52a99232b2514d93c71fb7f3f87` and forged a valid tag for `amount=99999&to=eve!!` with AAD `hdr:v1:admin`.

## Fix
Enforce strict nonce uniqueness (`FixedUniqueNonceGCMService`) using a random 32-bit prefix + monotonic 64-bit counter (or AES-GCM-SIV for nonce-misuse resistance).
