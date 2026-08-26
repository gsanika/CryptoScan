"""Sample auth module with real crypto usage — used as scanner test fixture."""
import hashlib
import rsa
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA as RSA2


def hash_password_weak(password: str) -> str:
    # deliberately weak — should be flagged
    return hashlib.md5(password.encode()).hexdigest()


def hash_password_ok(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def generate_keys():
    (pubkey, privkey) = rsa.newkeys(2048)
    return pubkey, privkey


def sign_token(privkey, message: bytes):
    signature = rsa.sign(message, privkey, 'SHA-256')
    return signature


def encrypt_payload(key: bytes, data: bytes):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return ciphertext, tag


def legacy_key_gen():
    key = RSA2.generate(1024)
    return key
