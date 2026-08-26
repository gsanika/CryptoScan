"""
signing.py
Position: project root, alongside database.py / blockchain_client.py / risk_engine.py

Real digital-signature layer for CBOM/scan hashes.

Kept deliberately separate from blockchain_client.py: the master plan
requires an actual sign -> verify step distinct from anchoring the
hash on-chain -
    hash -> private key -> signature
    signature + public key -> verify (MATCH / FAIL)
This module owns that keypair and those two operations. blockchain_client.py
only owns "put a hash on a chain" - it does not sign anything itself
beyond the Ethereum transaction signing web3 already does for you.

Algorithm: Ed25519 (via the `cryptography` package, already in
requirements.txt). This is the CryptoScan platform's own operational
signing key - it protects the integrity of a scan record itself,
before that record ever reaches the chain. It is intentionally NOT a
PQC algorithm; ML-DSA/ML-KEM are what the *scanner* recommends for
crypto found in *scanned* codebases, which is a separate concern from
how this platform signs its own outputs. If you want the platform's
own signing to be PQC as well later, swap this module's internals for
an ML-DSA implementation - callers (`sign_hash` / `verify_signature`)
don't need to change.
"""

import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

BASE_DIR = Path(__file__).resolve().parent
KEY_DIR = BASE_DIR / "keys"
PRIVATE_KEY_PATH = KEY_DIR / "signing_private_key.pem"
PUBLIC_KEY_PATH = KEY_DIR / "signing_public_key.pem"


def _generate_and_save_keypair():
    KEY_DIR.mkdir(parents=True, exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    PRIVATE_KEY_PATH.write_bytes(private_bytes)
    PUBLIC_KEY_PATH.write_bytes(public_bytes)

    # Private key must never be group/world readable.
    os.chmod(PRIVATE_KEY_PATH, 0o600)

    return private_key, public_key


def _load_keypair():
    if not PRIVATE_KEY_PATH.exists() or not PUBLIC_KEY_PATH.exists():
        return _generate_and_save_keypair()

    private_key = serialization.load_pem_private_key(
        PRIVATE_KEY_PATH.read_bytes(),
        password=None,
    )
    public_key = serialization.load_pem_public_key(
        PUBLIC_KEY_PATH.read_bytes(),
    )

    return private_key, public_key


_PRIVATE_KEY, _PUBLIC_KEY = _load_keypair()


def get_public_key_pem():
    """Returns the platform's current public key as a PEM string."""
    return PUBLIC_KEY_PATH.read_text()


def sign_hash(hex_hash):
    """
    Sign a hex-encoded hash (e.g. the CBOM/scan SHA-256 hex digest)
    with the platform's private key.
    Returns the signature as a hex string.
    """
    message = bytes.fromhex(hex_hash)
    signature = _PRIVATE_KEY.sign(message)
    return signature.hex()


def verify_signature(hex_hash, signature_hex, public_key_pem=None):
    """
    Verify a signature against a hex-encoded hash.
    Uses the platform's current public key unless a specific
    public_key_pem is supplied (needed to verify older signatures
    after a key rotation).
    Never raises - returns True/False.
    """
    try:
        message = bytes.fromhex(hex_hash)
        signature = bytes.fromhex(signature_hex)

        if public_key_pem:
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode("utf-8")
            )
        else:
            public_key = _PUBLIC_KEY

        public_key.verify(signature, message)
        return True

    except (InvalidSignature, ValueError):
        return False
