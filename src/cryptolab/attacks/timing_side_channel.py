"""Timing side-channel measurement and byte-by-byte recovery experiment."""

from __future__ import annotations

import statistics
import time
from dataclasses import dataclass
from typing import Callable

from scipy import stats


@dataclass
class TimingMeasurement:
    prefix_len: int
    mean_ns: float
    median_ns: float
    std_ns: float
    samples_ns: list[int]


@dataclass
class TimingComparisonSummary:
    naive_measurements: list[TimingMeasurement]
    constant_measurements: list[TimingMeasurement]
    naive_welch_t: float
    naive_p_value: float
    constant_welch_t: float
    constant_p_value: float


def measure_prefix_timings(
    verify_fn: Callable[[bytes], bool],
    secret_token: bytes,
    prefix_lengths: list[int] | None = None,
    trials_per_length: int = 400,
    warmup: int = 100,
) -> list[TimingMeasurement]:
    """Measure verification latency in nanoseconds across increasing matching prefix lengths."""
    n = len(secret_token)
    if prefix_lengths is None:
        prefix_lengths = [0, n // 4, n // 2, (3 * n) // 4, n - 1]

    # Warmup
    dummy = bytes([b ^ 0xFF for b in secret_token])
    for _ in range(warmup):
        verify_fn(dummy)

    results: list[TimingMeasurement] = []
    for plen in prefix_lengths:
        candidate = bytearray(secret_token)
        for i in range(plen, n):
            candidate[i] ^= 0xFF
        cand_bytes = bytes(candidate)

        samples: list[int] = []
        for _ in range(trials_per_length):
            t0 = time.perf_counter_ns()
            verify_fn(cand_bytes)
            t1 = time.perf_counter_ns()
            samples.append(t1 - t0)

        # Trim top 5% OS scheduling outliers for cleaner descriptive stats
        sorted_s = sorted(samples)
        trimmed = sorted_s[: int(len(sorted_s) * 0.95)]
        results.append(
            TimingMeasurement(
                prefix_len=plen,
                mean_ns=statistics.mean(trimmed),
                median_ns=statistics.median(trimmed),
                std_ns=statistics.stdev(trimmed) if len(trimmed) > 1 else 0.0,
                samples_ns=trimmed,
            )
        )
    return results


def run_timing_comparison(
    naive_verify: Callable[[bytes], bool],
    constant_verify: Callable[[bytes], bool],
    secret_token: bytes,
    trials_per_length: int = 500,
) -> TimingComparisonSummary:
    """Compare timing distributions between naive early-exit and constant-time comparison."""
    n = len(secret_token)
    lengths = list(range(0, n, max(1, n // 8)))
    if (n - 1) not in lengths:
        lengths.append(n - 1)

    naive_m = measure_prefix_timings(naive_verify, secret_token, lengths, trials_per_length)
    const_m = measure_prefix_timings(constant_verify, secret_token, lengths, trials_per_length)

    naive_t, naive_p = stats.ttest_ind(naive_m[-1].samples_ns, naive_m[0].samples_ns, equal_var=False)
    const_t, const_p = stats.ttest_ind(const_m[-1].samples_ns, const_m[0].samples_ns, equal_var=False)

    return TimingComparisonSummary(
        naive_measurements=naive_m,
        constant_measurements=const_m,
        naive_welch_t=float(naive_t),
        naive_p_value=float(naive_p),
        constant_welch_t=float(const_t),
        constant_p_value=float(const_p),
    )
