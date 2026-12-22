"""A small encrypted store for the secrets a template refers to as ${vault.name}. It needs INFRACODE_ENCRYPTION_KEY."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from core.security.encryption import AES256GCMEncryption
from core.state import write_private


class SecretVault:
    def __init__(self, vault_path: str = ".infracode/vault", encryption_key: str | None = None):
        self._encryption = AES256GCMEncryption(encryption_key)
        self._folder = Path(vault_path)
        self._folder.mkdir(parents=True, exist_ok=True)
        self._file = self._folder / "secrets.vault"
        self._log = self._folder / "access.log"
        # a wrong key stops here, before anything can overwrite the file
        self._secrets = json.loads(self._encryption.decrypt(self._file.read_text(encoding="utf-8"))) if self._file.exists() else {}

    def _save(self):
        write_private(self._file, self._encryption.encrypt(json.dumps(self._secrets)))

    def _note(self, action: str, key: str, user: str):
        entry = {"timestamp": datetime.now(timezone.utc).isoformat(), "action": action, "key": key, "user": user}
        with open(os.open(self._log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")

    def set_secret(self, key: str, value: str, user: str = "system"):
        """Store a secret, or its next version."""
        version = self._secrets.get(key, {}).get("version", 0) + 1
        self._secrets[key] = {"value": value, "version": version, "created_at": datetime.now(timezone.utc).isoformat()}
        self._save()
        self._note("set", key, user)

    def get_secret(self, key: str, user: str = "system") -> str | None:
        if key not in self._secrets:
            return None
        self._note("get", key, user)
        return self._secrets[key]["value"]

    def delete_secret(self, key: str, user: str = "system") -> bool:
        if self._secrets.pop(key, None) is None:
            return False
        self._save()
        self._note("delete", key, user)
        return True

    def list_secrets(self) -> list[dict]:
        """The names and versions, without the values."""
        return [{"key": key, "version": item["version"], "created_at": item["created_at"]} for key, item in sorted(self._secrets.items())]
