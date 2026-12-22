"""AES-256-GCM for the state and the vault: nobody can read them without the key, or change them unnoticed."""

import base64
import hashlib
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_VARIABLE = "INFRACODE_ENCRYPTION_KEY"
MARK = "infracode2:"
ROUNDS = 600_000  # PBKDF2 with SHA-256, for a key that is a passphrase


class AES256GCMEncryption:
    NONCE_SIZE = 12
    SALT_SIZE = 16
    KEY_SIZE = 32

    def __init__(self, key: str | None = None):
        """The key is 32 bytes in base64 or hex, or a passphrase. Without one it is read from the environment."""
        key = key or os.environ.get(KEY_VARIABLE)
        if not key:
            raise ValueError(f"set {KEY_VARIABLE} first; 'infracode key' prints a new one")
        self._text = key
        self._raw = self._decode(key)

    @classmethod
    def _decode(cls, key: str) -> bytes | None:
        for decode in (lambda text: base64.b64decode(text, validate=True), bytes.fromhex):
            try:
                raw = decode(key)
            except ValueError:
                continue
            if len(raw) == cls.KEY_SIZE:
                return raw
        return None

    def _key(self, salt: bytes) -> bytes:
        return self._raw or hashlib.pbkdf2_hmac("sha256", self._text.encode(), salt, ROUNDS, dklen=self.KEY_SIZE)

    def encrypt(self, plaintext: str, aad: str | None = None) -> str:
        salt, nonce = secrets.token_bytes(self.SALT_SIZE), secrets.token_bytes(self.NONCE_SIZE)
        sealed = AESGCM(self._key(salt)).encrypt(nonce, plaintext.encode(), aad.encode() if aad else None)
        return MARK + base64.b64encode(salt + nonce + sealed).decode()

    def decrypt(self, text: str, aad: str | None = None) -> str:
        if text.startswith(MARK):
            raw = base64.b64decode(text[len(MARK):])
            key, raw = self._key(raw[: self.SALT_SIZE]), raw[self.SALT_SIZE:]
        else:  # written before the salt was random
            raw = base64.b64decode(text)
            key = self._raw or hashlib.pbkdf2_hmac("sha256", self._text.encode(), b"infracode-salt-v1", 100000, dklen=self.KEY_SIZE)
        try:
            return AESGCM(key).decrypt(raw[: self.NONCE_SIZE], raw[self.NONCE_SIZE:], aad.encode() if aad else None).decode()
        except InvalidTag as error:
            raise ValueError("the key is wrong, or the file was changed") from error

    @staticmethod
    def generate_key() -> str:
        return base64.b64encode(secrets.token_bytes(32)).decode()
