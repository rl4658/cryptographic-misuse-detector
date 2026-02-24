"""
Vulnerable Python cryptography sample — demonstrates all 6 misuse categories.
DO NOT USE IN PRODUCTION. This file exists solely for static analysis testing.
"""
import hashlib
import random
from Crypto.Cipher import AES

# ── CWE-321: Hardcoded cryptographic key ──────────────────────────────────────
SECRET_KEY = b"hardcoded_key_16"  # VULN: key is baked into source

# ── CWE-327: Weak hash algorithm (MD5 for password hashing) ──────────────────
def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # VULN: MD5 is cryptographically broken

# ── CWE-327: Weak hash algorithm (SHA-1 for signing) ─────────────────────────
def sign_data(data):
    return hashlib.sha1(data).hexdigest()  # VULN: SHA-1 collision attacks exist

# ── CWE-327: ECB mode reveals data patterns ───────────────────────────────────
def encrypt_ecb(data):
    cipher = AES.new(SECRET_KEY, AES.MODE_ECB)  # VULN: ECB leaks plaintext structure
    return cipher.encrypt(data)

# ── CWE-329: Static / reused IV ───────────────────────────────────────────────
STATIC_IV = b"\x00" * 16  # VULN: fixed IV allows IV-reuse attacks

def encrypt_cbc(data):
    cipher = AES.new(SECRET_KEY, AES.MODE_CBC, STATIC_IV)
    return cipher.encrypt(data)

# ── CWE-338: Insecure PRNG for key material ───────────────────────────────────
def generate_key():
    return bytes([random.randint(0, 255) for _ in range(16)])  # VULN: not cryptographically secure

# ── CWE-326: Insufficient key length (64-bit) ────────────────────────────────
WEAK_KEY = b"weakkey!"  # VULN: only 8 bytes / 64 bits — far below 128-bit minimum
