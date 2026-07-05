"""
generate_sample_data.py
-------------------------
Creates SAFE, synthetic test fixtures so the test suite never depends on
real malware samples, real phishing emails, or real third-party API calls.

Generates:
  - sample_data/clean_email.eml       (a normal, benign email)
  - sample_data/phishy_email.eml      (synthetic BEC-style email, fictional content)
  - sample_data/clean_image.png       (random natural-ish noise image)
  - sample_data/stego_image.png       (image with deliberately uniform LSBs,
                                        i.e. a synthetic positive case for the
                                        steganography heuristic — NOT real stego
                                        payload, just a uniform-random LSB plane)
"""

import os
import numpy as np
from PIL import Image

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
os.makedirs(OUT_DIR, exist_ok=True)


def write_clean_email():
    content = """From: Alice Smith <alice@example.com>
To: Bob Jones <bob@example.com>
Reply-To: alice@example.com
Subject: Lunch next week?

Hi Bob,

Hope you're doing well! Are you free for lunch next Tuesday around noon?
Let me know what works for you.

Best,
Alice
"""
    with open(os.path.join(OUT_DIR, "clean_email.eml"), "w") as f:
        f.write(content)


def write_phishy_email():
    # Entirely fictional brand/domain names; illustrates the *pattern*
    # (urgency + financial ask + reply-to mismatch) without copying any
    # real-world phishing template.
    content = """From: "Acme Billing" <billing@acme-corp.com>
To: employee@example.com
Reply-To: support@acrne-c0rp-billing.com
Subject: URGENT: Account will be suspended - action required

Dear Customer,

Your account will be suspended within 24 hours due to a billing issue.
Please update your banking details immediately by wire transfer to avoid
service interruption. Failure to respond as soon as possible will result
in permanent account closure.

Acme Billing Team
"""
    with open(os.path.join(OUT_DIR, "phishy_email.eml"), "w") as f:
        f.write(content)


def write_clean_image():
    # Flat, low-frequency image (like a logo/screenshot block): solid color
    # patches with no per-pixel noise, so the LSB plane is strongly biased
    # (not close to uniform 50/50) -- representative of how natural,
    # uncompressed-noise-free graphics look to the LSB heuristic.
    h, w = 64, 64
    arr = np.zeros((h, w, 3), dtype=np.uint8)
    arr[:, : w // 2] = (40, 80, 120)
    arr[:, w // 2 :] = (200, 180, 160)
    Image.fromarray(arr, mode="RGB").save(os.path.join(OUT_DIR, "clean_image.png"))


def write_stego_like_image():
    # Synthetic positive case: LSB plane set to fully uniform random bits.
    # This is NOT a real steganographic payload, just a statistical pattern
    # that should trip the LSB-uniformity heuristic for test purposes.
    h, w = 64, 64
    rng = np.random.default_rng(7)
    base = np.full((h, w, 3), 128, dtype=np.uint8)
    random_lsb = rng.integers(0, 2, size=base.shape).astype(np.uint8)
    arr = (base & 0b11111110) | random_lsb
    Image.fromarray(arr, mode="RGB").save(os.path.join(OUT_DIR, "stego_image.png"))


if __name__ == "__main__":
    write_clean_email()
    write_phishy_email()
    write_clean_image()
    write_stego_like_image()
    print(f"Sample data written to {OUT_DIR}")
