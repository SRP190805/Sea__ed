import struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from . import derive_key, parse

def unseal(blob, password):
    salt, nonce, label, header, body = parse(blob)
    try:
        plain = AESGCM(derive_key(password, salt)).decrypt(nonce, body, header)
    except InvalidTag:
        raise ValueError("Wrong password, or the file or its label was changed.")
    n = struct.unpack(">H", plain[:2])[0]
    return plain[2:2+n].decode(errors="ignore"), plain[2+n:], label
