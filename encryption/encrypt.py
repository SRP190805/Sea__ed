import json, os, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from . import MAGIC, derive_key

def seal(data, filename, password, to="", note=""):
    salt, nonce = os.urandom(16), os.urandom(12)
    label = json.dumps({"to": to[:80], "note": note[:200]}).encode()
    header = MAGIC + salt + nonce + struct.pack(">H", len(label)) + label
    name = filename.encode()[:255]
    plain = struct.pack(">H", len(name)) + name + data   # filename stays secret
    return header + AESGCM(derive_key(password, salt)).encrypt(nonce, plain, header)
