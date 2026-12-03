"""AES-CTR keystream recovery and AES-GCM Forbidden Attack (nonce reuse in GF(2^128))."""

from __future__ import annotations

import random
from dataclasses import dataclass

from ..primitives import xor_bytes

# ---------------------------------------------------------------------------
# AES-CTR Nonce Reuse
# ---------------------------------------------------------------------------


def ctr_recover_plaintext(known_pt: bytes, known_ct: bytes, target_ct: bytes) -> bytes:
    """Recover `target_pt` from two ciphertexts encrypted under the same CTR keystream."""
    keystream = xor_bytes(known_pt, known_ct)
    return xor_bytes(target_ct, keystream)


# ---------------------------------------------------------------------------
# AES-GCM Forbidden Attack (GF(2^128) GHASH key recovery + tag forgery)
# ---------------------------------------------------------------------------

_GF128_R = 0xE1000000000000000000000000000000
_MASK128 = (1 << 128) - 1


def gf128_mul(x: int, y: int) -> int:
    """Multiply two elements in GF(2^128) using NIST SP 800-38D bit-reflected representation."""
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= _GF128_R
    return z


def gf128_pow(x: int, exp: int) -> int:
    res = 1 << 127  # multiplicative identity 1 in bit-reflected GF(2^128)
    base = x
    while exp > 0:
        if exp & 1:
            res = gf128_mul(res, base)
        base = gf128_mul(base, base)
        exp >>= 1
    return res


def gf128_inv(x: int) -> int:
    if x == 0:
        raise ZeroDivisionError("0 has no inverse in GF(2^128)")
    return gf128_pow(x, (1 << 128) - 2)


def _ghash_blocks(aad: bytes, ciphertext: bytes) -> list[int]:
    """Build the 128-bit GHASH input blocks (AAD || pad || CT || pad || len_block)."""
    blocks: list[int] = []
    for data in (aad, ciphertext):
        padded = data + b"\x00" * ((16 - len(data) % 16) % 16)
        for i in range(0, len(padded), 16):
            blocks.append(int.from_bytes(padded[i : i + 16], "big"))
    len_block = ((len(aad) * 8) << 64) | (len(ciphertext) * 8)
    blocks.append(len_block)
    return blocks


def ghash(h: int, aad: bytes, ciphertext: bytes) -> int:
    """Compute GHASH(H, A, C) in GF(2^128)."""
    y = 0
    for blk in _ghash_blocks(aad, ciphertext):
        y = gf128_mul(y ^ blk, h)
    return y


# Polynomials over GF(2^128) represented as list[int] where coeffs[i] is coeff of X^i
def _poly_trim(p: list[int]) -> list[int]:
    out = list(p)
    while out and out[-1] == 0:
        out.pop()
    return out


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    n = max(len(a), len(b))
    res = [0] * n
    for i in range(len(a)):
        res[i] ^= a[i]
    for i in range(len(b)):
        res[i] ^= b[i]
    return _poly_trim(res)


def _poly_mul(a: list[int], b: list[int]) -> list[int]:
    if not a or not b:
        return []
    res = [0] * (len(a) + len(b) - 1)
    for i, ca in enumerate(a):
        if ca == 0:
            continue
        for j, cb in enumerate(b):
            if cb != 0:
                res[i + j] ^= gf128_mul(ca, cb)
    return _poly_trim(res)


def _poly_divmod(a: list[int], b: list[int]) -> tuple[list[int], list[int]]:
    b = _poly_trim(b)
    if not b:
        raise ZeroDivisionError("Polynomial division by zero")
    rem = _poly_trim(a)
    deg_b = len(b) - 1
    inv_lc = gf128_inv(b[-1])
    quot = [0] * max(1, len(rem) - deg_b)
    while len(rem) - 1 >= deg_b and rem:
        deg_r = len(rem) - 1
        shift = deg_r - deg_b
        factor = gf128_mul(rem[-1], inv_lc)
        quot[shift] ^= factor
        for i in range(deg_b + 1):
            rem[shift + i] ^= gf128_mul(factor, b[i])
        rem = _poly_trim(rem)
    return _poly_trim(quot), rem


def _poly_mod(a: list[int], mod_p: list[int]) -> list[int]:
    return _poly_divmod(a, mod_p)[1]


def _poly_gcd(a: list[int], b: list[int]) -> list[int]:
    a, b = _poly_trim(a), _poly_trim(b)
    while b:
        a, b = b, _poly_divmod(a, b)[1]
    if not a:
        return []
    inv_lc = gf128_inv(a[-1])
    return [gf128_mul(c, inv_lc) for c in a]


def _poly_powmod(base: list[int], exp: int, mod_p: list[int]) -> list[int]:
    one = [1 << 127]
    res = one
    b = _poly_mod(base, mod_p)
    while exp > 0:
        if exp & 1:
            res = _poly_mod(_poly_mul(res, b), mod_p)
        b = _poly_mod(_poly_mul(b, b), mod_p)
        exp >>= 1
    return res


def _cantor_zassenhaus_roots(f: list[int], rng: random.Random) -> list[int]:
    """Find all roots in GF(2^128) of a monic square-free polynomial `f` whose roots are all in GF(2^128)."""
    f = _poly_trim(f)
    deg = len(f) - 1
    if deg <= 0:
        return []
    if deg == 1:
        # X + c0 = 0 => X = c0
        return [f[0]]

    roots: list[int] = []
    stack = [f]
    exp = (1 << 127) - 1
    while stack:
        cur = stack.pop()
        d = len(cur) - 1
        if d == 0:
            continue
        if d == 1:
            inv_lc = gf128_inv(cur[-1])
            roots.append(gf128_mul(cur[0], inv_lc))
            continue
        while True:
            a_rand = rng.getrandbits(128)
            # Compute (X + a_rand)^((2^128 - 1)/3)? No, in char 2, Tr(z) or (X + a)^((2^128-1))?
            # Actually in GF(2^128), multiplicative group order is 2^128 - 1 (odd).
            # Every nonzero element has a 3rd root or we can use trace polynomial:
            # Tr(X) = X + X^2 + X^4 + ... + X^(2^127) has roots for half of GF(2^128)!
            # Even simpler: (a*X + b)^((2^128 - 1) // 3) - 1 splits with prob ~ 2/3!
            # Wait: 2^128 - 1 is divisible by 3!
            # Let's compute g = ((X + a_rand)^((2^128 - 1) // 3) + 1) mod cur
            t = _poly_powmod([a_rand, 1 << 127], ((1 << 128) - 1) // 3, cur)
            g = _poly_gcd(cur, _poly_add(t, [1 << 127]))
            if 0 < len(g) - 1 < d:
                q, _ = _poly_divmod(cur, g)
                stack.append(g)
                stack.append(q)
                break
    return roots


def find_ghash_key_candidates(
    aad1: bytes,
    ct1: bytes,
    tag1: bytes,
    aad2: bytes,
    ct2: bytes,
    tag2: bytes,
) -> list[int]:
    """Recover candidate GHASH keys H in GF(2^128) from two (AAD, CT, Tag) tuples with the same nonce."""
    b1 = _ghash_blocks(aad1, ct1)
    b2 = _ghash_blocks(aad2, ct2)
    max_len = max(len(b1), len(b2))
    # Pad shorter block list on the left (higher powers of H) with 0
    b1 = [0] * (max_len - len(b1)) + b1
    b2 = [0] * (max_len - len(b2)) + b2

    # Polynomial: (T1 ^ T2) + sum_{k=1..max_len} (b1[max_len-k] ^ b2[max_len-k]) * H^k = 0
    t_diff = int.from_bytes(tag1, "big") ^ int.from_bytes(tag2, "big")
    coeffs = [t_diff]
    for k in range(1, max_len + 1):
        coeffs.append(b1[max_len - k] ^ b2[max_len - k])
    f = _poly_trim(coeffs)
    if len(f) <= 1:
        return []

    # Normalize to monic
    inv_lc = gf128_inv(f[-1])
    f = [gf128_mul(c, inv_lc) for c in f]

    # Intersect with X^(2^128) - X to extract linear factors (roots in GF(2^128))
    x_poly = [0, 1 << 127]
    xp = _poly_powmod(x_poly, 1 << 128, f)
    split = _poly_gcd(f, _poly_add(xp, x_poly))
    return _cantor_zassenhaus_roots(split, random.Random(42))


@dataclass
class GCMForgeryResult:
    recovered_h: int
    forged_ciphertext: bytes
    forged_tag: bytes


def gcm_forbidden_attack(
    known_pt1: bytes,
    ct1: bytes,
    tag1: bytes,
    aad1: bytes,
    ct2: bytes,
    tag2: bytes,
    aad2: bytes,
    target_plaintext: bytes,
    target_aad: bytes,
    oracle_verify_fn,
) -> GCMForgeryResult:
    """
    Execute the AES-GCM Forbidden Attack on nonce reuse:
    1. Recover GHASH key H via GF(2^128) polynomial root-finding.
    2. Recover E_K(J_0) = T1 ^ GHASH(H, A1, C1).
    3. Forge (forged_ct, forged_tag) for `target_plaintext` (up to len(ct1)) and `target_aad`.
    """
    candidates = find_ghash_key_candidates(aad1, ct1, tag1, aad2, ct2, tag2)
    if not candidates:
        raise RuntimeError("No GHASH key candidates found")

    keystream = xor_bytes(known_pt1, ct1)
    if len(target_plaintext) > len(keystream):
        raise ValueError("target_plaintext exceeds known keystream length")
    forged_ct = xor_bytes(target_plaintext, keystream[: len(target_plaintext)])

    t1_int = int.from_bytes(tag1, "big")
    for h in candidates:
        ek_j0 = t1_int ^ ghash(h, aad1, ct1)
        forged_tag_int = ghash(h, target_aad, forged_ct) ^ ek_j0
        forged_tag = forged_tag_int.to_bytes(16, "big")
        try:
            oracle_verify_fn(forged_ct, forged_tag, target_aad)
            return GCMForgeryResult(
                recovered_h=h,
                forged_ciphertext=forged_ct,
                forged_tag=forged_tag,
            )
        except Exception:
            continue

    raise RuntimeError("None of the candidate H values produced a valid forged tag")
