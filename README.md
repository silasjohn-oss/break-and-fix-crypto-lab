# Break-and-Fix Cryptography Lab

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![Crypto](https://img.shields.io/badge/Focus-Applied%20Cryptography-purple)
![Tests](https://img.shields.io/badge/Tests-5%20passed-brightgreen)

> **TL;DR:** A hands-on, Cryptopals-style cryptography lab implementing **5 classic protocol/primitive flaws**, **working exploits from scratch**, **quantitative side-channel measurements**, and **verified cryptographic fixes** (AEAD, HMAC, unique nonces, and constant-time comparison).

---

## At a Glance: Flaws, Attacks, Measured Results & Fixes

| # | Flaw | Attack Implemented | Measured Result | Verified Fix | Write-up |
|---|---|---|---|---|---|
| 1 | **AES-CBC PKCS#7 Padding Oracle** | Block-by-block oracle decryption | Recovered **52B** (4 blocks) in **8,605 queries** (`134.45`/byte) | AES-128-GCM (`InvalidTag`) | [01_cbc_padding_oracle.md](docs/writeups/01_cbc_padding_oracle.md) |
| 2 | **Unauthenticated AES-CBC** | Deterministic CBC bit-flipping | Injected `;admin=true;` without key | AES-128-GCM with AAD | [02_cbc_bit_flipping.md](docs/writeups/02_cbc_bit_flipping.md) |
| 3 | **Secret-Prefix MAC** `SHA256(k \|\| m)` | Pure-Python Merkle-Damgård length extension | Forged valid MAC for `&role=admin` | `HMAC-SHA256` | [03_hash_length_extension.md](docs/writeups/03_hash_length_extension.md) |
| 4 | **AES-CTR & GCM Nonce Reuse** | Keystream recovery + $\mathbb{F}_{2^{128}}$ **Forbidden Attack** | Recovered GHASH key `H = 0x2ca4b52a9923...` & forged tag | Monotonic unique 96-bit nonces | [04_ctr_gcm_nonce_reuse.md](docs/writeups/04_ctr_gcm_nonce_reuse.md) |
| 5 | **Naive Early-Exit Compare** | Nanosecond timing side-channel | `522.5 ns -> 3121.3 ns` (**Welch's $t=859.0, p=0.0$**) | `hmac.compare_digest` ($t=-1.47, p=0.141$) | [05_timing_side_channel.md](docs/writeups/05_timing_side_channel.md) |

---

## Visual Measurements

| Timing Side-Channel (Naive vs. Constant-Time) | Padding Oracle Query Scaling |
|---|---|
| ![Timing Side Channel](docs/figures/timing_side_channel.png) | ![Padding Oracle Queries](docs/figures/padding_oracle_queries.png) |

📄 **Full Technical Report:** [report/Crypto_Lab_Report.pdf](report/Crypto_Lab_Report.pdf)

---

## Quickstart

```bash
# 1. Install dependencies
pip install cryptography matplotlib numpy scipy pytest

# 2. Run pytest suite (verifies all 5 attacks break vulnerable services & fail on fixed services)
python -m pytest tests -v

# 3. Re-run all experiments, regenerate JSON metrics, plots, and PDF report
$env:PYTHONPATH="src"
python scripts/run_all_experiments.py
python scripts/generate_report.py
```

## Repository Structure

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
├── scripts/
│   ├── run_all_experiments.py
│   └── generate_report.py
├── results/metrics.json
├── docs/
│   ├── figures/
│   └── writeups/
├── report/Crypto_Lab_Report.pdf
└── tests/test_lab.py
```
