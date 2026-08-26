"""
auth.py
Position: project root, alongside database.py / risk_engine.py / blockchain_client.py

Real JWT-based authentication for Module 1 (Backend Core).

- Passwords are hashed with Werkzeug's PBKDF2 implementation
  (generate_password_hash / check_password_hash) - never stored or
  compared in plaintext.
- Sessions are stateless JWTs (PyJWT), signed with HS256.
- No dummy/"skip login" shortcut - every protected route runs a real
  token decode + expiry check.
"""

import os
import datetime
from functools import wraps

import jwt
from flask import request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash


# --------------------------------------------------
# Secret key
# --------------------------------------------------
# MUST come from an environment variable in anything beyond a local
# dev checkout. The fallback below only exists so the app still boots
# on a fresh clone - never let it survive past localhost.

JWT_SECRET = os.environ.get(
    "CRYPTOSCAN_JWT_SECRET",
    "dev-only-change-me",
)

JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = 12

VALID_ROLES = ("admin", "analyst", "developer", "auditor")


# --------------------------------------------------
# Password hashing
# --------------------------------------------------

def hash_password(plain_password):
    return generate_password_hash(plain_password)


def verify_password(plain_password, password_hash):
    return check_password_hash(password_hash, plain_password)


# --------------------------------------------------
# JWT issue / decode
# --------------------------------------------------

def issue_token(user):
    payload = {
        "sub": user.id,
        "username": user.username,
        "role": user.role,
        "iat": datetime.datetime.utcnow(),
        "exp": datetime.datetime.utcnow()
        + datetime.timedelta(hours=JWT_EXPIRY_HOURS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token):
    """Returns the decoded payload, or raises a jwt exception on failure."""
    return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])


def _extract_token_from_header():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    return auth_header[len("Bearer "):].strip()


# --------------------------------------------------
# Route decorators
# --------------------------------------------------

def login_required(fn):
    """Rejects the request with 401 unless a valid, unexpired JWT is present."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = _extract_token_from_header()

        if not token:
            return jsonify({"error": "missing bearer token"}), 401

        try:
            payload = decode_token(token)
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "invalid token"}), 401

        request.user = payload
        return fn(*args, **kwargs)

    return wrapper


def role_required(*allowed_roles):
    """login_required + restricts to specific roles (e.g. 'admin', 'auditor')."""

    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if request.user.get("role") not in allowed_roles:
                return jsonify({"error": "insufficient role"}), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator
