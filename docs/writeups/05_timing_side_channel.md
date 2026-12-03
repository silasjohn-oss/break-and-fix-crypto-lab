# 05 — Timing Side-Channel: Naive vs. Constant-Time Comparison

## Root Cause
`VulnerableTimingAuthService` compares a candidate token against the secret using an early-exit loop (`naive_compare`), returning `False` on the first mismatching byte. Execution time scales linearly with the length of the matching prefix.

## Experimental Setup
We measured verification latency in nanoseconds (`time.perf_counter_ns()`) across 800 trials per prefix length (0 to 63 matching bytes on a 64-byte token, trimming the top 5% OS scheduling outliers) for both `naive_compare` and `hmac.compare_digest`.

## Measured Results
| Implementation | 0-Byte Match Mean (ns) | 63-Byte Match Mean (ns) | Welch's $t$ | $p$-value |
|---|---|---|---|---|
| Naive early-exit | 522.50 | 3121.32 | 858.992 | 0.0 |
| `hmac.compare_digest` | 288.95 | 285.79 | -1.472 | 0.141 |

See `docs/figures/timing_side_channel.png` for the full latency curve.

## Fix
Use `hmac.compare_digest` (`FixedConstantTimeAuthService`), which processes all bytes in constant time regardless of where the first difference occurs.
