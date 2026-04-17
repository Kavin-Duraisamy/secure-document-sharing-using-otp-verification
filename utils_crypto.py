# utils_crypto.py
from cryptography.fernet import Fernet
import base64
import os

def make_fernet_from_master(master_key_b64: str) -> Fernet:
    """Return a Fernet built from base64 master_key string (from .env)."""
    return Fernet(master_key_b64.encode())

def generate_file_key() -> bytes:
    """Generate a random fernet key for a file (bytes, base64)."""
    return Fernet.generate_key()  # bytes

def encrypt_bytes(data: bytes, file_key_b64: bytes) -> bytes:
    f = Fernet(file_key_b64)
    return f.encrypt(data)

def decrypt_bytes(token: bytes, file_key_b64: bytes) -> bytes:
    f = Fernet(file_key_b64)
    return f.decrypt(token)

def wrap_file_key(file_key_b64: bytes, master_fernet: Fernet) -> bytes:
    """Encrypt (wrap) the per-file key using master key (so DB stores wrapped key)."""
    # file_key_b64 is bytes already
    return master_fernet.encrypt(file_key_b64)

def unwrap_file_key(wrapped_key: bytes, master_fernet: Fernet) -> bytes:
    return master_fernet.decrypt(wrapped_key)
