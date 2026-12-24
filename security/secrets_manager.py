"""Secret storage for provider credentials.

Rules (spec sections 4 and 13):
  * credentials are never written to a plain file
  * credentials are never printed, logged or exported by default
  * the encryption key comes from the environment (``ELITE_SECRET_KEY``), i.e.
    from GitHub Actions secrets in CI, never from the repository
  * without a key the engine refuses to persist credentials and says so
"""
from __future__ import annotations

import base64
import hashlib
import os
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken


class SecretsUnavailable(RuntimeError):
    pass


def derive_key(material: str) -> bytes:
    """Derive a Fernet key from arbitrary key material (env secret)."""
    digest = hashlib.sha256(material.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


class SecretsManager:
    def __init__(self, key_material: Optional[str] = None):
        material = key_material if key_material is not None else os.environ.get("ELITE_SECRET_KEY", "")
        self._fernet = Fernet(derive_key(material)) if material else None

    @property
    def available(self) -> bool:
        return self._fernet is not None

    def encrypt(self, value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        if self._fernet is None:
            raise SecretsUnavailable(
                "ELITE_SECRET_KEY is not set; refusing to store a credential in plain text"
            )
        return self._fernet.encrypt(value.encode("utf-8")).decode("ascii")

    def decrypt(self, token: Optional[str]) -> Optional[str]:
        if not token:
            return None
        if self._fernet is None:
            raise SecretsUnavailable("ELITE_SECRET_KEY is not set; cannot decrypt a stored credential")
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise SecretsUnavailable("stored credential cannot be decrypted with the current key") from exc


def provider_credentials(provider_key: str, env: Optional[dict] = None) -> dict:
    """Read a provider's credentials from environment variables (Actions secrets)."""
    env = os.environ if env is None else env
    prefix = provider_key.upper().replace("-", "_")
    return {
        "username": env.get(f"{prefix}_USERNAME") or env.get(f"{prefix}_USER") or env.get(f"{prefix}_TOKEN"),
        "password": env.get(f"{prefix}_PASSWORD") or env.get(f"{prefix}_SECRET"),
        "token": env.get(f"{prefix}_TOKEN"),
        "endpoint": env.get(f"{prefix}_ENDPOINT"),
    }


def redact(value: Optional[str]) -> str:
    if not value:
        return ""
    if len(value) <= 4:
        return "***"
    return value[:2] + "***" + value[-2:]
