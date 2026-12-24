"""Console/API authentication: scrypt password hashing, JWT sessions, RBAC."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import time
from typing import Any, Dict, Optional

import jwt

ROLES = ("viewer", "analyst", "admin")
_RANK = {r: i for i, r in enumerate(ROLES)}
_N, _R, _P = 2 ** 14, 8, 1
MIN_PASSWORD_LEN = 12


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return "scrypt${}${}${}${}${}".format(_N, _R, _P, base64.b64encode(salt).decode(),
                                          base64.b64encode(digest).decode())


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, n, r, p, salt, digest = encoded.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              dklen=len(base64.b64decode(digest)))
        return hmac.compare_digest(calc, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def check_password_policy(password: str) -> None:
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LEN} characters")
    classes = sum(any(f(c) for c in password) for f in (str.islower, str.isupper, str.isdigit,
                                                       lambda c: not c.isalnum()))
    if classes < 3:
        raise ValueError("password needs at least three of: lower case, upper case, digit, symbol")


# Fixed valid hash so logins for unknown/disabled accounts still perform the
# same scrypt work, avoiding username enumeration through response timing.
DUMMY_PASSWORD_HASH = hash_password("defsiem-dummy-password")


def role_allows(role: str, required: str) -> bool:
    return _RANK.get(role, -1) >= _RANK.get(required, 999)


def load_or_create_secret(path: str) -> bytes:
    if os.path.exists(path):
        with open(path, "rb") as fh:
            data = fh.read().strip()
        if len(data) >= 32:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            return data
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    data = secrets.token_hex(32).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return data


class TokenIssuer:
    def __init__(self, secret: bytes, ttl_seconds: int = 28800) -> None:
        self._secret = secret
        self.ttl = ttl_seconds

    def issue(self, username: str, role: str) -> str:
        now = int(time.time())
        return jwt.encode({"sub": username, "role": role, "iat": now, "exp": now + self.ttl,
                           "iss": "defsiem", "jti": secrets.token_hex(8)}, self._secret, algorithm="HS256")

    def verify(self, token: str) -> Optional[Dict[str, Any]]:
        try:
            return jwt.decode(token, self._secret, algorithms=["HS256"], issuer="defsiem",
                              options={"require": ["exp", "sub", "role"]})
        except jwt.PyJWTError:
            return None
