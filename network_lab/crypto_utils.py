import os
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from .config import PBKDF2_ROUNDS

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32

def derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Password is required")
    return PBKDF2(password, salt, dkLen=KEY_SIZE, count=PBKDF2_ROUNDS,
                  hmac_hash_module=SHA256)

def encrypt_chunk(password: str, plaintext: bytes, aad: bytes):
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return salt, nonce, tag, ciphertext

def decrypt_chunk(password: str, salt: bytes, nonce: bytes, tag: bytes,
                  ciphertext: bytes, aad: bytes):
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)
