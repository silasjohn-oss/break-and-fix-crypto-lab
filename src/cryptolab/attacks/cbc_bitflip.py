"""CBC bit-flipping attack against unauthenticated AES-CBC tokens."""

from __future__ import annotations

from ..primitives import BLOCK_SIZE


def cbc_bitflip_forge_admin(
    issue_fn,
) -> tuple[bytes, bytes]:
    """
    Exploit unauthenticated AES-CBC to inject `;admin=true;` into the token.

    Prefix is `comment1=cooking%20MCs;userdata=` (32 bytes = 2 full blocks).
    We supply a 16-byte userdata block of known placeholder bytes and flip
    the corresponding bytes in ciphertext block 1 (index 16..31) so that
    block 2 decrypts to `XXXXX;admin=true`.
    """
    prefix_len = len(b"comment1=cooking%20MCs;userdata=")  # 32 bytes
    assert prefix_len == 2 * BLOCK_SIZE

    target_payload = b"AAAA;admin=true;"
    assert len(target_payload) == BLOCK_SIZE
    placeholder = b"A" * BLOCK_SIZE

    iv, ct = issue_fn(placeholder.decode("ascii"))
    forged_ct = bytearray(ct)
    # Flipping byte i in block 1 (offset 16..31) flips byte i in decrypted block 2
    for i in range(BLOCK_SIZE):
        forged_ct[BLOCK_SIZE + i] ^= placeholder[i] ^ target_payload[i]

    return iv, bytes(forged_ct)
