"""Cryptographic primitives and helpers used across the lab."""

from __future__ import annotations

import hmac
import os
import struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BLOCK_SIZE = 16


class InvalidPaddingError(ValueError):
    """Raised when PKCS#7 padding validation fails."""


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Apply PKCS#7 padding to `data` for the given `block_size`."""
    if not 1 <= block_size <= 255:
        raise ValueError("block_size must be in [1, 255]")
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(padded: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Validate and strip PKCS#7 padding; raises InvalidPaddingError on invalid padding."""
    if not padded or len(padded) % block_size != 0:
        raise InvalidPaddingError("Data length is not a non-zero multiple of block size")
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > block_size:
        raise InvalidPaddingError("Invalid PKCS#7 padding byte value")
    if padded[-pad_len:] != bytes([pad_len] * pad_len):
        raise InvalidPaddingError("Invalid PKCS#7 padding bytes")
    return padded[:-pad_len]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings up to the length of the shorter input."""
    return bytes(x ^ y for x, y in zip(a, b))


def aes_ecb_encrypt_block(key: bytes, block: bytes) -> bytes:
    """Encrypt a single 16-byte block with AES-ECB."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("Block must be 16 bytes")
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    enc = cipher.encryptor()
    return enc.update(block) + enc.finalize()


def aes_cbc_encrypt(key: bytes, plaintext: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt `plaintext` with AES-CBC and PKCS#7 padding. Returns (iv, ciphertext)."""
    if iv is None:
        iv = os.urandom(BLOCK_SIZE)
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV must be 16 bytes")
    padded = pkcs7_pad(plaintext, BLOCK_SIZE)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return iv, enc.update(padded) + enc.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-CBC ciphertext and strip PKCS#7 padding."""
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV must be 16 bytes")
    if not ciphertext or len(ciphertext) % BLOCK_SIZE != 0:
        raise InvalidPaddingError("Ciphertext length must be a non-zero multiple of 16")
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    return pkcs7_unpad(padded, BLOCK_SIZE)


def aes_ctr_crypt(key: bytes, nonce16: bytes, data: bytes) -> bytes:
    """Encrypt or decrypt `data` using AES-CTR with a 16-byte initial counter block."""
    if len(nonce16) != BLOCK_SIZE:
        raise ValueError("CTR nonce/counter block must be 16 bytes")
    cipher = Cipher(algorithms.AES(key), modes.CTR(nonce16))
    cryptor = cipher.encryptor()
    return cryptor.update(data) + cryptor.finalize()


def aes_gcm_encrypt(key: bytes, nonce12: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Encrypt with AES-GCM. Returns (ciphertext, 16-byte tag)."""
    if len(nonce12) != 12:
        raise ValueError("GCM nonce must be 12 bytes")
    aesgcm = AESGCM(key)
    ct_and_tag = aesgcm.encrypt(nonce12, plaintext, aad)
    return ct_and_tag[:-16], ct_and_tag[-16:]


def aes_gcm_decrypt(key: bytes, nonce12: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """Decrypt and verify AES-GCM ciphertext + tag."""
    if len(nonce12) != 12 or len(tag) != 16:
        raise ValueError("Invalid nonce or tag length")
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce12, ciphertext + tag, aad)


# ---------------------------------------------------------------------------
# Pure-Python SHA-256 (for transparent Merkle-Damgard length extension)
# ---------------------------------------------------------------------------

_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

_SHA256_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def sha256_md_pad(message_len_bytes: int) -> bytes:
    """Compute Merkle-Damgard padding for SHA-256 given total message length in bytes."""
    bit_len = message_len_bytes * 8
    pad_zero_len = (56 - (message_len_bytes + 1) % 64) % 64
    return b"\x80" + (b"\x00" * pad_zero_len) + struct.pack(">Q", bit_len)


def sha256_compress_block(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    """Run one 64-byte SHA-256 compression step on `state`."""
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e) & g)
        temp1 = (h + s1 + ch + _SHA256_K[i] + w[i]) & 0xFFFFFFFF
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + maj) & 0xFFFFFFFF
        h = g
        g = f
        f = e
        e = (d + temp1) & 0xFFFFFFFF
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & 0xFFFFFFFF

    return tuple((x + y) & 0xFFFFFFFF for x, y in zip(state, (a, b, c, d, e, f, g, h)))


def sha256_with_state(
    data: bytes,
    initial_state: tuple[int, ...] = _SHA256_IV,
    prefix_len_bytes: int = 0,
) -> bytes:
    """Compute SHA-256 starting from `initial_state` after `prefix_len_bytes` already processed."""
    padded = data + sha256_md_pad(prefix_len_bytes + len(data))
    state = initial_state
    for i in range(0, len(padded), 64):
        state = sha256_compress_block(state, padded[i : i + 64])
    return struct.pack(">8I", *state)


# ---------------------------------------------------------------------------
# String / MAC comparison primitives
# ---------------------------------------------------------------------------


def naive_compare(a: bytes, b: bytes) -> bool:
    """Intentionally vulnerable early-exit byte comparison."""
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x != y:
            return False
    return True


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison via stdlib hmac.compare_digest."""
    return hmac.compare_digest(a, b)
