"""CBC PKCS#7 padding oracle attack."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..primitives import BLOCK_SIZE, pkcs7_unpad, xor_bytes


@dataclass
class PaddingOracleResult:
    recovered_plaintext: bytes
    queries: int
    blocks_decrypted: int


def decrypt_block(
    prev_block: bytes,
    target_block: bytes,
    oracle: Callable[[bytes, bytes], bool],
) -> bytes:
    """Recover the plaintext of a single 16-byte CBC block using a padding oracle."""
    intermediate = bytearray(BLOCK_SIZE)
    for pad_val in range(1, BLOCK_SIZE + 1):
        idx = BLOCK_SIZE - pad_val
        crafted_prev = bytearray(BLOCK_SIZE)
        for j in range(idx + 1, BLOCK_SIZE):
            crafted_prev[j] = intermediate[j] ^ pad_val

        found = False
        for guess in range(256):
            crafted_prev[idx] = guess
            if oracle(bytes(crafted_prev), target_block):
                # Disambiguate pad_val == 1 false positive (e.g., ... 0x02 0x02)
                if pad_val == 1 and idx > 0:
                    check = bytearray(crafted_prev)
                    check[idx - 1] ^= 0x01
                    if not oracle(bytes(check), target_block):
                        continue
                intermediate[idx] = guess ^ pad_val
                found = True
                break
        if not found:
            raise RuntimeError(f"Padding oracle failed at byte index {idx}")

    return xor_bytes(bytes(intermediate), prev_block)


def padding_oracle_attack(
    iv: bytes,
    ciphertext: bytes,
    oracle: Callable[[bytes, bytes], bool],
    query_counter: Callable[[], int] | None = None,
) -> PaddingOracleResult:
    """Decrypt an arbitrary-length AES-CBC ciphertext using only a padding oracle."""
    if len(iv) != BLOCK_SIZE or len(ciphertext) % BLOCK_SIZE != 0 or not ciphertext:
        raise ValueError("Invalid IV or ciphertext length")

    start_queries = query_counter() if query_counter else 0
    blocks = [iv] + [ciphertext[i : i + BLOCK_SIZE] for i in range(0, len(ciphertext), BLOCK_SIZE)]
    recovered = bytearray()
    for i in range(1, len(blocks)):
        recovered.extend(decrypt_block(blocks[i - 1], blocks[i], oracle))

    end_queries = query_counter() if query_counter else 0
    return PaddingOracleResult(
        recovered_plaintext=pkcs7_unpad(bytes(recovered), BLOCK_SIZE),
        queries=end_queries - start_queries,
        blocks_decrypted=len(blocks) - 1,
    )
