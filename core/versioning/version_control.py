"""Who applied which template, when, and what came of it."""

import json
import secrets
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from core.state import write_private


@dataclass
class ChangeRecord:
    change_id: str
    timestamp: str
    author: str
    action: str  # apply, destroy, rollback
    template: str
    resources_affected: list = field(default_factory=list)
    plan_summary: dict = field(default_factory=dict)
    status: str = "pending"  # pending, success, partial_failure, failed
    message: str = ""


class VersionControl:
    def __init__(self, history_dir: str = ".infracode/history"):
        self._file = Path(history_dir) / "changelog.json"
        self._file.parent.mkdir(parents=True, exist_ok=True)
        self._changes: list[dict] = json.loads(self._file.read_text(encoding="utf-8")) if self._file.exists() else []

    def _save(self):
        write_private(self._file, json.dumps(self._changes, indent=2, default=str))

    def record_change(self, action: str, template: str, author: str = "system", resources: list | None = None,
                      plan_summary: dict | None = None, message: str = "") -> ChangeRecord:
        change = ChangeRecord(secrets.token_hex(6), datetime.now(timezone.utc).isoformat(), author, action, template,
                              resources or [], plan_summary or {}, message=message)
        self._changes.append(asdict(change))
        self._save()
        return change

    def update_status(self, change_id: str, status: str, message: str = ""):
        for change in self._changes:
            if change["change_id"] == change_id:
                change["status"] = status
                change["message"] = message or change["message"]
        self._save()

    def get_history(self, limit: int = 50) -> list[dict]:
        """The latest change first."""
        return self._changes[::-1][:limit]


def start_repository(folder: str, message: str) -> bool:
    """git init and a first commit. A project works without git, so a failure is not an error."""
    try:
        for command in (["git", "init"], ["git", "add", "-A"], ["git", "commit", "-m", message]):
            subprocess.run(command, cwd=folder, capture_output=True, check=True)
        return True
    except (OSError, subprocess.CalledProcessError):
        return False
