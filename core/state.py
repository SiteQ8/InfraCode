"""The record of what was applied: one file, its earlier versions, and a lock while it changes.

With INFRACODE_ENCRYPTION_KEY set the files are encrypted with AES-256-GCM. Without it they are plain JSON.
"""

import base64
import hashlib
import json
import logging
import os
import secrets
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.security.encryption import KEY_VARIABLE, MARK, AES256GCMEncryption

logger = logging.getLogger("infracode.state")


def now() -> datetime:
    return datetime.now(timezone.utc)


def write_private(path: Path, text: str):
    """Write the whole file or none of it, readable by its owner only."""
    draft = path.with_name(path.name + ".new")
    with open(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(draft, path)


def checksum(resources: dict) -> str:
    return hashlib.sha256(json.dumps(resources, sort_keys=True, default=str).encode()).hexdigest()


@dataclass
class StateLock:
    lock_id: str
    owner: str
    created_at: str
    expires_at: str
    operation: str = ""


class StateManager:
    MAX_HISTORY = 50

    def __init__(self, state_dir: str = ".infracode/state", encryption_key: str | None = None):
        self.state_dir = Path(state_dir)
        self._history_dir = self.state_dir / "history"
        self._history_dir.mkdir(parents=True, exist_ok=True)
        self._state_file = self.state_dir / "infracode.state"
        self._lock_file = self.state_dir / "infracode.lock"
        self._key = encryption_key or os.environ.get(KEY_VARIABLE)
        self._resources: dict[str, dict] = {}
        self._serial = 0
        self._load()

    @property
    def encrypted(self) -> bool:
        return bool(self._key)

    @property
    def serial(self) -> int:
        return self._serial

    # Reading and writing

    def _read(self, path: Path) -> dict:
        text = path.read_text(encoding="utf-8")
        if text.startswith(MARK):
            if not self._key:
                raise ValueError(f"the state is encrypted: set {KEY_VARIABLE} to the key it was written with")
            data = json.loads(AES256GCMEncryption(self._key).decrypt(text))
        elif text.lstrip().startswith("{"):
            data = json.loads(text)
        else:
            data = json.loads(self._read_old(text))
        if data.get("checksum") and data["checksum"] != checksum(data.get("resources", {})):
            raise ValueError(f"{path} does not match its checksum, so it was changed or damaged")
        return data

    def _read_old(self, text: str) -> str:
        """The first version wrote Fernet with a key, and base64 without one."""
        if self._key:
            from cryptography.fernet import Fernet, InvalidToken
            try:
                return Fernet(self._key.encode()).decrypt(text.encode()).decode()
            except (InvalidToken, ValueError):
                pass
        return base64.b64decode(text).decode()

    def _write(self, path: Path, data: dict):
        text = json.dumps(data, indent=2, default=str)
        write_private(path, AES256GCMEncryption(self._key).encrypt(text) if self._key else text)

    def _load(self):
        if self._state_file.exists():
            data = self._read(self._state_file)
            self._resources, self._serial = data.get("resources", {}), data.get("serial", 0)

    def save(self):
        self._serial += 1
        data = {
            "serial": self._serial,
            "timestamp": now().isoformat(),
            "resources": self._resources,
            "checksum": checksum(self._resources),
        }
        self._write(self._history_dir / f"state-{self._serial:06d}.json", data)
        self._write(self._state_file, data)
        for old in sorted(self._history_dir.glob("state-*.json"))[: -self.MAX_HISTORY]:
            old.unlink()

    # Resources

    def get_resources(self) -> dict:
        return dict(self._resources)

    def get_resource(self, resource_id: str) -> dict | None:
        return self._resources.get(resource_id)

    def set_resource(self, resource_id: str, data: dict, fingerprint: str = ""):
        self._resources[resource_id] = {**data, "fingerprint": fingerprint, "last_modified": now().isoformat()}

    def remove_resource(self, resource_id: str) -> bool:
        return self._resources.pop(resource_id, None) is not None

    # The lock

    def acquire_lock(self, owner: str, operation: str = "", timeout: int = 300) -> StateLock:
        started = now()
        lock = StateLock(secrets.token_hex(8), owner, started.isoformat(), (started + timedelta(seconds=timeout)).isoformat(), operation)
        for _ in range(2):
            try:
                with open(os.open(self._lock_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
                    json.dump(asdict(lock), handle)
                return lock
            except FileExistsError:
                held = self._held_lock()
                if held and datetime.fromisoformat(held.expires_at) > started:
                    raise RuntimeError(f"{held.owner} is changing the state until {held.expires_at[11:16]} UTC, or run 'state unlock'") from None
                self._lock_file.unlink(missing_ok=True)
        raise RuntimeError("the state is locked")

    def _held_lock(self) -> StateLock | None:
        try:
            return StateLock(**json.loads(self._lock_file.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            return None

    def release_lock(self, lock_id: str):
        held = self._held_lock()
        if held and held.lock_id != lock_id:
            raise RuntimeError("the lock belongs to somebody else")
        self._lock_file.unlink(missing_ok=True)

    def force_unlock(self) -> bool:
        there = self._lock_file.exists()
        self._lock_file.unlink(missing_ok=True)
        return there

    # Earlier versions

    def list_versions(self) -> list[dict]:
        versions = []
        for path in sorted(self._history_dir.glob("state-*.json")):
            try:
                data = self._read(path)
            except ValueError as error:
                logger.warning("%s cannot be read: %s", path, error)
                continue
            versions.append({"serial": data["serial"], "timestamp": data["timestamp"], "resource_count": len(data["resources"])})
        return versions

    def rollback(self, serial: int) -> dict:
        """Take the record back to an earlier version. It is saved as a new version, so nothing is lost."""
        path = self._history_dir / f"state-{serial:06d}.json"
        if not path.exists():
            raise FileNotFoundError(f"there is no version {serial}")
        self._resources = self._read(path)["resources"]
        self.save()
        return {"rolled_back_to": serial, "new_serial": self._serial}

    def export_state(self, path: str):
        """A plain copy, even when the state is encrypted."""
        write_private(Path(path), json.dumps({"serial": self._serial, "resources": self._resources}, indent=2, default=str))
