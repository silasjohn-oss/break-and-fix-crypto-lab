"""Pytest suite verifying all vulnerable-vs-fixed cryptography lab behaviors."""

from __future__ import annotations

import os
import pytest
from cryptography.exceptions import InvalidTag

from cryptolab.attacks.cbc_bitflip import cbc_bitflip_forge_admin
from cryptolab.attacks.length_extension import length_extension_attack
from cryptolab.attacks.nonce_reuse import ctr_recover_plaintext, gcm_forbidden_attack
from cryptolab.attacks.padding_oracle import padding_oracle_attack
from cryptolab.attacks.timing_side_channel import run_timing_comparison
from cryptolab.fixed_services import (
    FixedAEADService,
    FixedConstantTimeAuthService,
    FixedHMACService,
    FixedUniqueNonceGCMService,
)
from cryptolab.vulnerable_services import (
    VulnerableCBCProfileService,
    VulnerableCTRNonceReuseService,
    VulnerableGCMNonceReuseService,
    VulnerablePaddingOracleService,
    VulnerableSecretPrefixMACService,
    VulnerableTimingAuthService,
)


def test_padding_oracle_breaks_vulnerable_and_fails_on_fixed() -> None:
    svc = VulnerablePaddingOracleService()
    pt = b"secret-token-for-padding-oracle-test!"
    iv, ct = svc.encrypt_secret(pt)
    res = padding_oracle_attack(iv, ct, svc.check_padding, lambda: svc.oracle_queries)
    assert res.recovered_plaintext == pt
    assert res.queries > 0

    fixed = FixedAEADService()
    nonce, f_ct, f_tag = fixed.encrypt_secret(pt)
    tampered = bytearray(f_ct)
    tampered[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        fixed.decrypt_secret(nonce, bytes(tampered), f_tag)


def test_cbc_bitflip_breaks_vulnerable_and_fails_on_fixed() -> None:
    svc = VulnerableCBCProfileService()
    iv, forged_ct = cbc_bitflip_forge_admin(svc.issue_token)
    assert svc.is_admin(iv, forged_ct) is True

    fixed = FixedAEADService()
    nonce, f_ct, f_tag = fixed.issue_token("A" * 16)
    tampered = bytearray(f_ct)
    tampered[16] ^= 0x05
    with pytest.raises(InvalidTag):
        fixed.is_admin(nonce, bytes(tampered), f_tag)


def test_hash_length_extension_breaks_vulnerable_and_fails_on_fixed() -> None:
    svc = VulnerableSecretPrefixMACService()
    msg = b"account=1001&role=user"
    mac = svc.sign(msg)
    forged_msg, forged_mac = length_extension_attack(msg, mac, b"&role=admin", svc.secret_length)
    assert svc.verify(forged_msg, forged_mac) is True

    fixed = FixedHMACService()
    h_mac = fixed.sign(msg)
    f_msg2, f_mac2 = length_extension_attack(msg, h_mac, b"&role=admin", 32)
    assert fixed.verify(f_msg2, f_mac2) is False


def test_ctr_and_gcm_nonce_reuse_break_vulnerable_and_fixed_enforces_unique_nonces() -> None:
    ctr = VulnerableCTRNonceReuseService()
    m1 = b"Attack at dawn! Keystream reuse leaks!"
    m2 = b"Secret payload: 0xDEADBEEF_CAFEBABE!"
    c1 = ctr.encrypt(m1)
    c2 = ctr.encrypt(m2)
    assert ctr_recover_plaintext(m1, c1, c2) == m2

    gcm = VulnerableGCMNonceReuseService()
    aad1, pt1 = b"aad-one", b"user=alice&amount=10"
    aad2, pt2 = b"aad-two", b"user=bob!!&amount=20"
    ct1, tag1 = gcm.encrypt(pt1, aad1)
    ct2, tag2 = gcm.encrypt(pt2, aad2)
    target_pt = b"user=eve!!&amount=99"
    target_aad = b"aad-admin"
    res = gcm_forbidden_attack(
        pt1, ct1, tag1, aad1, ct2, tag2, aad2,
        target_pt, target_aad, gcm.verify_and_decrypt,
    )
    assert gcm.verify_and_decrypt(res.forged_ciphertext, res.forged_tag, target_aad) == target_pt

    fixed_gcm = FixedUniqueNonceGCMService()
    n1, _, _ = fixed_gcm.encrypt(pt1, aad1)
    n2, _, _ = fixed_gcm.encrypt(pt2, aad2)
    assert n1 != n2


def test_timing_side_channel_leak_in_naive_vs_constant_time() -> None:
    token = os.urandom(64)
    vuln = VulnerableTimingAuthService(token)
    fixed = FixedConstantTimeAuthService(token)
    summary = run_timing_comparison(vuln.verify, fixed.verify, token, trials_per_length=400)
    assert summary.naive_measurements[-1].mean_ns > summary.naive_measurements[0].mean_ns
    assert summary.naive_p_value < 0.01
