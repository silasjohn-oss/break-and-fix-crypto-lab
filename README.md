# Break-and-Fix Cryptography Lab

A self-contained Python cryptography laboratory implementing five classic protocol/primitive flaws, working attacks against each flaw, quantitative measurements, and verified cryptographic fixes.

## Vulnerabilities & Fixes Covered

| # | Flaw | Attack | Measured Result | Fix | Write-up |
|---|------|--------|-----------------|-----|----------|
| 1 | AES-CBC PKCS#7 Padding Oracle | Block-by-block oracle decryption | 52B (4 blocks) recovered in 8,605 queries (134.45/byte) | AES-128-GCM (AEAD) | [01_cbc_padding_oracle.md](docs/writeups/01_cbc_padding_oracle.md) |
| 2 | Unauthenticated AES-CBC Token | Deterministic CBC bit-flipping | Injected `;admin=true;` without key | AES-128-GCM with AAD | [02_cbc_bit_flipping.md](docs/writeups/02_cbc_bit_flipping.md) |
| 3 | Secret-Prefix MAC `SHA256(k \|\| m)` | Merkle-Damgard length extension | Forged valid MAC for `&role=admin` | HMAC-SHA256 | [03_hash_length_extension.md](docs/writeups/03_hash_length_extension.md) |
| 4 | AES-CTR & AES-GCM Nonce Reuse | Keystream reuse + GF(2^128) Forbidden Attack | Recovered GHASH key `H` & forged tag | Monotonic unique 96-bit nonces | [04_ctr_gcm_nonce_reuse.md](docs/writeups/04_ctr_gcm_nonce_reuse.md) |
| 5 | Naive Early-Exit Comparison | Nanosecond timing side-channel | 522.5 ns -> 3121.3 ns (Welch's t=859.0, p=0.0) | `hmac.compare_digest` (t=-1.47, p=0.141) | [05_timing_side_channel.md](docs/writeups/05_timing_side_channel.md) |

## Quickstart

```bash
# Run all tests (verifies attacks succeed on vulnerable services and fail on fixed services)
python -m pytest tests -v

# Run full experiment suite, regenerate JSON metrics and plots
PYTHONPATH=src python scripts/run_all_experiments.py
```

## Project Layout

```text
break-and-fix-crypto-lab/
├── src/cryptolab/
│   ├── primitives.py            # AES-CBC/CTR/GCM, PKCS#7, pure-Python SHA-256 compression, compare
│   ├── vulnerable_services.py   # Intentionally flawed local services
│   ├── fixed_services.py        # Hardened AEAD / HMAC / unique-nonce / constant-time services
│   └── attacks/
│       ├── padding_oracle.py
│       ├── cbc_bitflip.py
│       ├── length_extension.py
│       ├── nonce_reuse.py       # CTR keystream recovery + GF(2^128) Cantor-Zassenhaus GCM attack
│       └── timing_side_channel.py
├── scripts/run_all_experiments.py
├── results/metrics.json
├── docs/
│   ├── figures/
│   │   ├── timing_side_channel.png
│   │   └── padding_oracle_queries.png
│   └── writeups/
└── tests/test_lab.py
```
