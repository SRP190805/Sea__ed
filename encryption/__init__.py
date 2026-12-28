"""File format: MAGIC | salt(16) | nonce(12) | label_len(2) | label JSON | ciphertext.
Everything before the ciphertext is authenticated (AAD): readable, but not editable."""
import json, os, struct
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
MAGIC = b"SEAL1"
FIXED = len(MAGIC) + 16 + 12 + 2

def derive_key(password, salt):
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, 600_000).derive(password.encode())

def parse(blob):
    """Return (salt, nonce, label, header, ciphertext). The label is unverified here."""
    if len(blob) < FIXED or not blob.startswith(MAGIC):
        raise ValueError("This is not a sealed envelope file.")
    end = FIXED + struct.unpack(">H", blob[FIXED-2:FIXED])[0]
    try:
        label = json.loads(blob[FIXED:end])
        assert isinstance(label, dict) and end < len(blob)
    except (ValueError, AssertionError):
        raise ValueError("The envelope is damaged.")
    return blob[5:21], blob[21:33], label, blob[:end], blob[end:]
