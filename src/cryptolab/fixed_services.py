"""Fixed cryptographic services mitigating each flaw in `vulnerable_services.py`."""

from __future__ import annotations

import hashlib
import hmac
import os

from .primitives import aes_gcm_decrypt, aes_gcm_encrypt, constant_time_compare


class FixedAEADService:
    """Replaces unauthenticated CBC with AES-128-GCM (AEAD), defeating padding oracle and bit-flipping."""

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or os.urandom(16)

    def encrypt_secret(self, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes, bytes]:
        nonce = os.urandom(12)
        ct, tag = aes_gcm_encrypt(self._key, nonce, plaintext, aad)
        return nonce, ct, tag

    def decrypt_secret(self, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return aes_gcm_decrypt(self._key, nonce, ciphertext, tag, aad)

    def issue_token(self, userdata: str) -> tuple[bytes, bytes, bytes]:
        sanitized = userdata.replace(";", "%3B").replace("=", "%3D")
        payload = f"comment1=cooking%20MCs;userdata={sanitized};comment2=%20like%20a%20pound%20of%20bacon".encode()
        return self.encrypt_secret(payload, aad=b"profile-v1")

    def is_admin(self, nonce: bytes, ciphertext: bytes, tag: bytes) -> bool:
        plaintext = self.decrypt_secret(nonce, ciphertext, tag, aad=b"profile-v1")
        return b";admin=true;" in plaintext


class FixedHMACService:
    """Replaces SHA-256(secret || msg) with HMAC-SHA256, defeating length extension."""

    def __init__(self, secret: bytes | None = None) -> None:
        self._secret = secret or os.urandom(32)

    def sign(self, message: bytes) -> bytes:
        return hmac.new(self._secret, message, hashlib.sha256).digest()

    def verify(self, message: bytes, mac: bytes) -> bool:
        expected = self.sign(message)
        return constant_time_compare(expected, mac)


class FixedUniqueNonceGCMService:
    """Enforces monotonic unique 96-bit nonces per encryption, preventing keystream & GHASH key reuse."""

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or os.urandom(16)
        self._prefix = os.urandom(4)
        self._counter = 0

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes, bytes]:
        self._counter += 1
        nonce = self._prefix + self._counter.to_bytes(8, "big")
        ct, tag = aes_gcm_encrypt(self._key, nonce, plaintext, aad)
        return nonce, ct, tag

    def verify_and_decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return aes_gcm_decrypt(self._key, nonce, ciphertext, tag, aad)


class FixedConstantTimeAuthService:
    """Authentication verifier using constant-time hmac.compare_digest."""

    def __init__(self, secret_token: bytes | None = None) -> None:
        self._secret_token = secret_token or os.urandom(16)

    def verify(self, candidate: bytes) -> bool:
        return constant_time_compare(candidate, self._secret_token)
