import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .auth import derive_aes_key


def encrypt_bytes(raw_data: bytes, password: str) -> bytes:
    """Encrypts bytes using AES-256-GCM with random 16-byte salt and 12-byte nonce."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_aes_key(password, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, raw_data, None)
    return salt + nonce + ciphertext


def decrypt_bytes(encrypted_blob: bytes, password: str) -> bytes:
    """Decrypts AES-256-GCM blob. Raises InvalidTag if password is wrong or file tampered."""
    if len(encrypted_blob) < 28:
        raise ValueError("Corrupted encrypted file.")
    salt = encrypted_blob[:16]
    nonce = encrypted_blob[16:28]
    ciphertext = encrypted_blob[28:]
    key = derive_aes_key(password, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)
