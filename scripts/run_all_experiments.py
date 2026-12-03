"""Run all Break-and-Fix Cryptography Lab experiments and generate plots + JSON metrics."""

from __future__ import annotations

import json
import os
from pathlib import Path

import matplotlib.pyplot as plt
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


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    results_dir = root / "results"
    figures_dir = root / "docs" / "figures"
    results_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    metrics: dict[str, object] = {}

    # 1. CBC Padding Oracle
    po_svc = VulnerablePaddingOracleService()
    secret_msg = b"TOP_SECRET_SESSION_KEY=9f8e7d6c5b4a3210;role=auditor"
    iv, ct = po_svc.encrypt_secret(secret_msg)
    po_res = padding_oracle_attack(iv, ct, po_svc.check_padding, lambda: po_svc.oracle_queries)
    assert po_res.recovered_plaintext == secret_msg

    # Verify FixedAEADService rejects tampering
    aead_svc = FixedAEADService()
    f_nonce, f_ct, f_tag = aead_svc.encrypt_secret(secret_msg)
    tampered_ct = bytearray(f_ct)
    tampered_ct[-1] ^= 0x01
    fixed_po_rejected = False
    try:
        aead_svc.decrypt_secret(f_nonce, bytes(tampered_ct), f_tag)
    except InvalidTag:
        fixed_po_rejected = True

    metrics["padding_oracle"] = {
        "plaintext_bytes": len(secret_msg),
        "blocks_decrypted": po_res.blocks_decrypted,
        "oracle_queries": po_res.queries,
        "avg_queries_per_byte": round(po_res.queries / (po_res.blocks_decrypted * 16), 2),
        "attack_succeeded_vulnerable": po_res.recovered_plaintext == secret_msg,
        "fixed_aead_rejected_tampering": fixed_po_rejected,
    }

    # 2. CBC Bit-Flipping
    bf_svc = VulnerableCBCProfileService()
    forged_iv, forged_ct = cbc_bitflip_forge_admin(bf_svc.issue_token)
    bf_vuln_admin = bf_svc.is_admin(forged_iv, forged_ct)

    fn, fct, ftag = aead_svc.issue_token("A" * 16)
    fct_tampered = bytearray(fct)
    fct_tampered[0] ^= 0x01
    bf_fixed_rejected = False
    try:
        aead_svc.is_admin(fn, bytes(fct_tampered), ftag)
    except InvalidTag:
        bf_fixed_rejected = True

    metrics["cbc_bitflipping"] = {
        "attack_succeeded_vulnerable": bf_vuln_admin,
        "fixed_aead_rejected_tampering": bf_fixed_rejected,
    }

    # 3. Hash Length Extension
    mac_svc = VulnerableSecretPrefixMACService()
    orig_msg = b"user=alice&role=viewer"
    orig_mac = mac_svc.sign(orig_msg)
    forged_msg, forged_mac = length_extension_attack(
        orig_msg, orig_mac, b"&role=admin", mac_svc.secret_length
    )
    le_vuln_valid = mac_svc.verify(forged_msg, forged_mac)

    hmac_svc = FixedHMACService()
    hmac_tag = hmac_svc.sign(orig_msg)
    _, forged_hmac_attempt = length_extension_attack(orig_msg, hmac_tag, b"&role=admin", 32)
    le_fixed_rejected = not hmac_svc.verify(forged_msg, forged_hmac_attempt)

    metrics["hash_length_extension"] = {
        "attack_succeeded_vulnerable": le_vuln_valid,
        "fixed_hmac_rejected": le_fixed_rejected,
    }

    # 4a. AES-CTR Nonce Reuse
    ctr_svc = VulnerableCTRNonceReuseService()
    m1 = b"Transfer $0100 to Alice immediately."
    m2 = b"Transfer $9999 to Mallory tonight!!"
    c1 = ctr_svc.encrypt(m1)
    c2 = ctr_svc.encrypt(m2)
    recovered_m2 = ctr_recover_plaintext(m1, c1, c2)

    # 4b. AES-GCM Nonce Reuse (Forbidden Attack)
    gcm_svc = VulnerableGCMNonceReuseService()
    aad1, pt1 = b"hdr:v1:alice", b"amount=00100&to=alice"
    aad2, pt2 = b"hdr:v1:bob!!", b"amount=00200&to=bob!!"
    g_ct1, g_tag1 = gcm_svc.encrypt(pt1, aad1)
    g_ct2, g_tag2 = gcm_svc.encrypt(pt2, aad2)
    target_pt = b"amount=99999&to=eve!!"
    target_aad = b"hdr:v1:admin"
    gcm_res = gcm_forbidden_attack(
        pt1, g_ct1, g_tag1, aad1, g_ct2, g_tag2, aad2,
        target_pt, target_aad, gcm_svc.verify_and_decrypt,
    )
    decrypted_forged = gcm_svc.verify_and_decrypt(
        gcm_res.forged_ciphertext, gcm_res.forged_tag, target_aad
    )

    fixed_gcm = FixedUniqueNonceGCMService()
    n1, fc1, ft1 = fixed_gcm.encrypt(pt1, aad1)
    n2, fc2, ft2 = fixed_gcm.encrypt(pt2, aad2)

    metrics["nonce_reuse"] = {
        "ctr_recovered_exact": recovered_m2 == m2,
        "gcm_forbidden_attack_forged_exact": decrypted_forged == target_pt,
        "recovered_h_hex": hex(gcm_res.recovered_h),
        "fixed_unique_nonces_distinct": n1 != n2,
    }

    # 5. Timing Side-Channel
    # Use a 64-byte token so Python loop timing differences are clearly measurable above OS noise
    secret_token = os.urandom(64)
    timing_vuln = VulnerableTimingAuthService(secret_token)
    timing_const = FixedConstantTimeAuthService(secret_token)
    t_summary = run_timing_comparison(
        timing_vuln.verify, timing_const.verify, secret_token, trials_per_length=800
    )

    metrics["timing_side_channel"] = {
        "token_bytes": len(secret_token),
        "naive_min_mean_ns": round(t_summary.naive_measurements[0].mean_ns, 2),
        "naive_max_mean_ns": round(t_summary.naive_measurements[-1].mean_ns, 2),
        "naive_welch_t": round(t_summary.naive_welch_t, 3),
        "naive_p_value": t_summary.naive_p_value,
        "constant_min_mean_ns": round(t_summary.constant_measurements[0].mean_ns, 2),
        "constant_max_mean_ns": round(t_summary.constant_measurements[-1].mean_ns, 2),
        "constant_welch_t": round(t_summary.constant_welch_t, 3),
        "constant_p_value": t_summary.constant_p_value,
    }

    (results_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # Plot 1: Timing side-channel
    fig, ax = plt.subplots(figsize=(8, 4.8), dpi=160)
    x_naive = [m.prefix_len for m in t_summary.naive_measurements]
    y_naive = [m.mean_ns for m in t_summary.naive_measurements]
    e_naive = [m.std_ns / (len(m.samples_ns) ** 0.5) for m in t_summary.naive_measurements]

    x_const = [m.prefix_len for m in t_summary.constant_measurements]
    y_const = [m.mean_ns for m in t_summary.constant_measurements]
    e_const = [m.std_ns / (len(m.samples_ns) ** 0.5) for m in t_summary.constant_measurements]

    ax.errorbar(x_naive, y_naive, yerr=e_naive, marker="o", capsize=4, label="Naive early-exit compare", linewidth=2)
    ax.errorbar(x_const, y_const, yerr=e_const, marker="s", capsize=4, label="Constant-time (hmac.compare_digest)", linewidth=2)
    ax.set_xlabel("Matching Prefix Length (bytes)")
    ax.set_ylabel("Mean Verification Latency (ns)")
    ax.set_title("Timing Side-Channel: Naive Early-Exit vs. Constant-Time Comparison")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(figures_dir / "timing_side_channel.png")
    plt.close(fig)

    # Plot 2: Padding oracle query scaling across message sizes
    sizes = [16, 32, 48, 64, 96]
    queries_list = []
    for sz in sizes:
        svc = VulnerablePaddingOracleService()
        msg = os.urandom(sz - 1)  # triggers sz bytes after 1-byte PKCS#7 pad
        iv_s, ct_s = svc.encrypt_secret(msg)
        res_s = padding_oracle_attack(iv_s, ct_s, svc.check_padding, lambda: svc.oracle_queries)
        queries_list.append(res_s.queries)

    fig, ax = plt.subplots(figsize=(7.5, 4.5), dpi=160)
    ax.plot(sizes, queries_list, marker="o", linewidth=2, color="#c0392b", label="Measured oracle queries")
    ax.plot(sizes, [s * 128 for s in sizes], linestyle="--", color="#7f8c8d", label="Theoretical avg (128 * N)")
    ax.set_xlabel("Ciphertext Length (bytes)")
    ax.set_ylabel("Oracle Queries")
    ax.set_title("CBC Padding Oracle Query Complexity vs. Ciphertext Size")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(figures_dir / "padding_oracle_queries.png")
    plt.close(fig)

    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
