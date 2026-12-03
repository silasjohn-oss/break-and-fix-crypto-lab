"""Intentionally flawed cryptographic services for local break-and-fix lab exercises."""

from __future__ import annotations

import hashlib
import os

from .primitives import (
    InvalidPaddingError,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    aes_ctr_crypt,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    naive_compare,
)


class VulnerablePaddingOracleService:
    """AES-128-CBC service that leaks PKCS#7 padding validity."""

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or os.urandom(16)
        self.oracle_queries = 0

    def encrypt_secret(self, plaintext: bytes) -> tuple[bytes, bytes]:
        return aes_cbc_encrypt(self._key, plaintext)

    def check_padding(self, iv: bytes, ciphertext: bytes) -> bool:
        """Oracle endpoint: returns True iff decrypted plaintext has valid PKCS#7 padding."""
        self.oracle_queries += 1
        try:
            aes_cbc_decrypt(self._key, iv, ciphertext)
            return True
        except InvalidPaddingError:
            return False


class VulnerableCBCProfileService:
    """Unauthenticated AES-128-CBC cookie service vulnerable to bit-flipping."""

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or os.urandom(16)

    def issue_token(self, userdata: str) -> tuple[bytes, bytes]:
        sanitized = userdata.replace(";", "%3B").replace("=", "%3D")
        payload = f"comment1=cooking%20MCs;userdata={sanitized};comment2=%20like%20a%20pound%20of%20bacon".encode()
        return aes_cbc_encrypt(self._key, payload)

    def is_admin(self, iv: bytes, ciphertext: bytes) -> bool:
        plaintext = aes_cbc_decrypt(self._key, iv, ciphertext)
        return b";admin=true;" in plaintext


class VulnerableSecretPrefixMACService:
    """Flawed MAC using SHA-256(secret || message), vulnerable to hash length extension."""

    def __init__(self, secret: bytes | None = None) -> None:
        self._secret = secret or os.urandom(16)

    @property
    def secret_length(self) -> int:
        return len(self._secret)

    def sign(self, message: bytes) -> bytes:
        return hashlib.sha256(self._secret + message).digest()

    def verify(self, message: bytes, mac: bytes) -> bool:
        expected = self.sign(message)
        return expected == mac


class VulnerableCTRNonceReuseService:
    """AES-128-CTR service that reuses a fixed 16-byte nonce across messages."""

    def __init__(self, key: bytes | None = None, fixed_nonce: bytes | None = None) -> None:
        self._key = key or os.urandom(16)
        self._fixed_nonce = fixed_nonce or os.urandom(16)

    def encrypt(self, plaintext: bytes) -> bytes:
        return aes_ctr_crypt(self._key, self._fixed_nonce, plaintext)


class VulnerableGCMNonceReuseService:
    """AES-128-GCM service that reuses a fixed 12-byte nonce across messages."""

    def __init__(self, key: bytes | None = None, fixed_nonce: bytes | None = None) -> None:
        self._key = key or os.urandom(16)
        self.fixed_nonce = fixed_nonce or os.urandom(12)

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
        return aes_gcm_encrypt(self._key, self.fixed_nonce, plaintext, aad)

    def verify_and_decrypt(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return aes_gcm_decrypt(self._key, self.fixed_nonce, ciphertext, tag, aad)


class VulnerableTimingAuthService:
    """Authentication token verifier using naive early-exit string comparison."""

    def __init__(self, secret_token: bytes | None = None) -> None:
        self._secret_token = secret_token or os.urandom(16)

    def verify(self, candidate: bytes) -> bool:
        return naive_compare(candidate, self._secret_token)
