"""Generate a technical PDF report for the Break-and-Fix Cryptography Lab."""

from __future__ import annotations

import json
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    metrics = json.loads((root / "results" / "metrics.json").read_text(encoding="utf-8"))
    figures_dir = root / "docs" / "figures"
    report_dir = root / "report"
    report_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = report_dir / "Crypto_Lab_Report.pdf"

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=letter,
        leftMargin=0.75 * inch,
        rightMargin=0.75 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "Title", parent=styles["Title"], fontSize=17, spaceAfter=6, textColor=colors.HexColor("#1a252f")
    )
    subtitle_style = ParagraphStyle(
        "Sub", parent=styles["Normal"], fontSize=10, textColor=colors.HexColor("#555555"), spaceAfter=14
    )
    h1 = ParagraphStyle(
        "H1", parent=styles["Heading1"], fontSize=12.5, spaceBefore=10, spaceAfter=5, textColor=colors.HexColor("#1a252f")
    )
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9.8, leading=13.5, spaceAfter=6)
    caption = ParagraphStyle(
        "Caption", parent=styles["Italic"], fontSize=8.5, textColor=colors.HexColor("#444444"), spaceAfter=10
    )

    po = metrics["padding_oracle"]
    bf = metrics["cbc_bitflipping"]
    le = metrics["hash_length_extension"]
    nr = metrics["nonce_reuse"]
    ts = metrics["timing_side_channel"]

    story = []
    story.append(Paragraph("Break-and-Fix Cryptography Lab: Technical Report", title_style))
    story.append(
        Paragraph(
            "Empirical Attacks, Quantitative Side-Channel Measurements, and Hardened AEAD/HMAC Remediations",
            subtitle_style,
        )
    )

    story.append(Paragraph("1. Executive Summary", h1))
    story.append(
        Paragraph(
            "This report documents five classic cryptographic implementation flaws, working proof-of-concept "
            "attacks implemented from scratch in Python, quantitative measurements of attack cost and statistical "
            "leakage, and verified cryptographic fixes. All attacks achieve 100% exploitation against the "
            "intentionally flawed services and are deterministically rejected by the hardened replacements.",
            body,
        )
    )

    summary_table = [
        ["Flaw", "Attack", "Measured Result", "Verified Fix"],
        [
            "CBC Padding Oracle",
            "Block-by-block PKCS#7 oracle",
            f"{po['plaintext_bytes']}B ({po['blocks_decrypted']} blocks) in {po['oracle_queries']} queries",
            "AES-128-GCM (InvalidTag)",
        ],
        [
            "Unauthenticated CBC",
            "Deterministic CBC bit-flipping",
            "Injected ;admin=true; without key",
            "AES-128-GCM with AAD",
        ],
        [
            "SHA256(k || m) MAC",
            "Merkle-Damgard length extension",
            "Forged MAC for &role=admin",
            "HMAC-SHA256",
        ],
        [
            "CTR & GCM Nonce Reuse",
            "Keystream + GF(2^128) Forbidden Attack",
            f"Recovered H={nr['recovered_h_hex'][:14]}... & forged tag",
            "Unique 96-bit nonces",
        ],
        [
            "Naive Byte Compare",
            "Nanosecond timing side-channel",
            f"t={ts['naive_welch_t']}, p={ts['naive_p_value']:.1e}",
            f"hmac.compare_digest (p={ts['constant_p_value']:.3f})",
        ],
    ]
    t = Table(summary_table, repeatRows=1, colWidths=[1.45 * inch, 1.85 * inch, 2.1 * inch, 1.5 * inch])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a252f")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.0),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f9fb")]),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(t)
    story.append(Spacer(1, 10))

    story.append(Paragraph("2. Symmetric Encryption Flaws (CBC Padding Oracle &amp; Bit-Flipping)", h1))
    story.append(
        Paragraph(
            f"<b>CBC Padding Oracle:</b> Exposing a 1-bit PKCS#7 padding validity oracle allows full decryption "
            f"without the key via P_i[j] = D_K(C_i)[j] XOR C_{{i-1}}[j]. Our attack recovered a "
            f"{po['plaintext_bytes']}-byte secret across {po['blocks_decrypted']} blocks in {po['oracle_queries']} "
            f"queries ({po['avg_queries_per_byte']} queries/byte), closely tracking the theoretical 128 queries/byte.",
            body,
        )
    )
    story.append(
        Paragraph(
            "<b>CBC Bit-Flipping:</b> Because CBC lacks integrity protection, flipping bytes in ciphertext block "
            "C_1 induces controlled XOR changes in plaintext block P_2, bypassing semicolon/equals sanitization "
            "to inject ';admin=true;'. Replacing CBC with AES-128-GCM (FixedAEADService) authenticates both "
            "ciphertext and AAD before decryption, rejecting any tampering with InvalidTag.",
            body,
        )
    )

    fig_po = figures_dir / "padding_oracle_queries.png"
    if fig_po.exists():
        story.append(Image(str(fig_po), width=5.8 * inch, height=3.3 * inch))
        story.append(
            Paragraph(
                "Figure 1: Measured CBC padding oracle query complexity vs. ciphertext length compared to 128 * N.",
                caption,
            )
        )

    story.append(PageBreak())

    story.append(Paragraph("3. Authentication &amp; Nonce Reuse Flaws", h1))
    story.append(
        Paragraph(
            "<b>Hash Length Extension:</b> A secret-prefix MAC SHA-256(secret || msg) exposes its internal "
            "Merkle-Damgard state as the 32-byte digest. Using a pure-Python SHA-256 compression function, our "
            "attack reconstructed the glue padding for the 16-byte secret, resumed compression from the original "
            "MAC, and forged a valid MAC for '&amp;role=admin'. Switching to HMAC-SHA256 prevents state continuation.",
            body,
        )
    )
    story.append(
        Paragraph(
            f"<b>AES-CTR &amp; AES-GCM Nonce Reuse:</b> Reusing a CTR nonce repeats the keystream, allowing trivial "
            f"plaintext recovery via C_1 XOR C_2 = P_1 XOR P_2. In AES-GCM, nonce reuse additionally cancels the "
            f"blinding mask E_K(J_0) between two tags, yielding a polynomial in the GHASH key H over GF(2^128). "
            f"Using Cantor-Zassenhaus factorization in GF(2^128), our attack recovered H = {nr['recovered_h_hex']} "
            f"and forged a valid authentication tag for an arbitrary target plaintext and AAD.",
            body,
        )
    )

    story.append(Paragraph("4. Timing Side-Channel Measurement", h1))
    story.append(
        Paragraph(
            f"We benchmarked {ts['token_bytes']}-byte token verification across 800 trials per matching prefix "
            f"length (trimming the top 5% OS scheduling outliers). The naive early-exit loop leaked prefix length "
            f"linearly ({ts['naive_min_mean_ns']} ns at 0 bytes to {ts['naive_max_mean_ns']} ns at 63 bytes; "
            f"Welch's t = {ts['naive_welch_t']}, p = {ts['naive_p_value']:.1e}). Constant-time "
            f"hmac.compare_digest exhibited no statistically significant difference ({ts['constant_min_mean_ns']} ns "
            f"vs. {ts['constant_max_mean_ns']} ns; Welch's t = {ts['constant_welch_t']}, "
            f"p = {ts['constant_p_value']:.3f}).",
            body,
        )
    )

    fig_ts = figures_dir / "timing_side_channel.png"
    if fig_ts.exists():
        story.append(Image(str(fig_ts), width=6.1 * inch, height=3.5 * inch))
        story.append(
            Paragraph(
                "Figure 2: Mean verification latency (ns) vs. matching prefix length for naive vs. constant-time comparison.",
                caption,
            )
        )

    doc.build(story)
    print(f"Generated report at {pdf_path}")


if __name__ == "__main__":
    main()
