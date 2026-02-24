"""
Secure Python cryptography sample — corrected versions for false-positive testing.
All six vulnerability categories have been properly remediated.
"""
import hashlib
import os
import secrets
from Crypto.Cipher import AES

# ── CWE-321 remediated: key loaded from environment, never hardcoded ──────────
KEY = bytes.fromhex(os.environ["CRYPTO_KEY"])

# ── CWE-327 remediated: SHA-256 for password hashing ─────────────────────────
def hash_password(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

# ── CWE-327 remediated: SHA-256 for data signing ─────────────────────────────
def sign_data(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

# ── CWE-327/ECB remediated: AES-GCM (authenticated encryption, no ECB) ───────
def encrypt_gcm(data: bytes) -> bytes:
    iv = secrets.token_bytes(16)          # fresh nonce each call
    cipher = AES.new(KEY, AES.MODE_GCM, nonce=iv)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return iv + tag + ciphertext

# ── CWE-329 remediated: fresh IV generated with CSPRNG ───────────────────────
def encrypt_cbc(data: bytes) -> bytes:
    iv = secrets.token_bytes(16)          # never reused
    cipher = AES.new(KEY, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(data)

# ── CWE-338 remediated: secrets module (OS CSPRNG) ───────────────────────────
def generate_key() -> bytes:
    return secrets.token_bytes(32)        # 256-bit, cryptographically secure

# ── CWE-326 remediated: 256-bit key ──────────────────────────────────────────
STRONG_KEY = secrets.token_bytes(32)     # 256 bits at runtime, never hardcoded
