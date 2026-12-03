"""SHA-256 Merkle-Damgard hash length extension attack."""

from __future__ import annotations

import struct

from ..primitives import sha256_md_pad, sha256_with_state


def length_extension_attack(
    original_message: bytes,
    original_mac: bytes,
    append_data: bytes,
    secret_length: int,
) -> tuple[bytes, bytes]:
    """
    Forge (forged_message, forged_mac) for SHA-256(secret || message) without knowing `secret`.
    """
    if len(original_mac) != 32:
        raise ValueError("SHA-256 MAC must be 32 bytes")

    glue_padding = sha256_md_pad(secret_length + len(original_message))
    forged_message = original_message + glue_padding + append_data
    total_prefix_len = secret_length + len(original_message) + len(glue_padding)

    state = struct.unpack(">8I", original_mac)
    forged_mac = sha256_with_state(
        append_data,
        initial_state=state,
        prefix_len_bytes=total_prefix_len,
    )
    return forged_message, forged_mac
