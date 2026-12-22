"""Compares a template with the recorded state, resource by resource and field by field."""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from core.providers import immutable_fields

SYMBOLS = {"create": "+", "update": "~", "delete": "-", "replace": "±", "no-op": " "}


@dataclass
class ResourceChange:
    resource_id: str
    resource_type: str
    provider: str
    action: str  # create, update, delete, replace, no-op
    before: dict | None = None
    after: dict | None = None
    diff: list = field(default_factory=list)

    @property
    def requires_replacement(self) -> bool:
        return self.action == "replace"

    def to_dict(self) -> dict:
        return {
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "provider": self.provider,
            "action": self.action,
            "before": self.before,
            "after": self.after,
            "diff": self.diff,
            "requires_replacement": self.requires_replacement,
        }


@dataclass
class ExecutionPlan:
    plan_id: str
    created_at: str
    template_name: str
    changes: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "plan_id": self.plan_id,
            "created_at": self.created_at,
            "template_name": self.template_name,
            "changes": [c.to_dict() for c in self.changes],
            "summary": self.summary,
            "warnings": self.warnings,
        }

    def format_text(self) -> str:
        lines = [f"Plan for {self.template_name}", ""]
        width = max((len(c.resource_id) for c in self.changes), default=0)
        for change in self.changes:
            if change.action == "no-op":
                continue
            lines.append(f"  {SYMBOLS[change.action]} {change.resource_id:<{width}}  {change.resource_type}, {change.action}")
            for item in change.diff:
                lines.append(f"      {item['field']}: {short(item.get('old'))} -> {short(item.get('new'))}")
        if len(lines) == 2:
            lines.append("  Nothing to change")
        s = self.summary
        lines += ["", f"{s['create']} to create, {s['update']} to update, {s['replace']} to replace, {s['delete']} to delete, {s['noop']} unchanged"]
        lines += [f"Note: {warning}" for warning in self.warnings]
        return "\n".join(lines)


def short(value, limit: int = 48) -> str:
    text = "(none)" if value is None else value if isinstance(value, str) else json.dumps(value, default=str)
    return text if len(text) <= limit else text[: limit - 3] + "..."


class PlanEngine:
    """Works out what has to change for the recorded state to match the template."""

    def generate_plan(self, desired_resources: list, current_state: dict, template_name: str = "unnamed") -> ExecutionPlan:
        now = datetime.now(timezone.utc)
        plan = ExecutionPlan(
            plan_id=hashlib.sha256(f"{now.isoformat()}{template_name}".encode()).hexdigest()[:16],
            created_at=now.isoformat(),
            template_name=template_name,
            summary={"create": 0, "update": 0, "delete": 0, "replace": 0, "noop": 0},
        )
        for resource in desired_resources:
            plan.changes.append(self._change(resource, current_state.get(resource.id)))
        wanted = {resource.id for resource in desired_resources}
        for resource_id in deletion_order({i: r for i, r in current_state.items() if i not in wanted}):
            current = current_state[resource_id]
            plan.changes.append(ResourceChange(
                resource_id, current.get("type", "unknown"), current.get("provider", ""), "delete", before=current.get("config", {}),
            ))
        for change in plan.changes:
            plan.summary["noop" if change.action == "no-op" else change.action] += 1
            if change.requires_replacement:
                plan.warnings.append(f"{change.resource_id} is deleted and created again, because one of its fields cannot be changed in place")
        return plan

    def _change(self, resource, current: dict | None) -> ResourceChange:
        change = ResourceChange(resource.id, resource.type, resource.provider, "create", after=resource.settings)
        if current is None:
            return change
        change.before = current.get("config", {})
        if resource.fingerprint == current.get("fingerprint"):
            change.action = "no-op"
            return change
        change.diff = compute_diff(change.before, change.after)
        fixed = {*immutable_fields(resource.type), *resource.metadata.get("immutable_fields", [])}
        moved = resource.type != current.get("type", resource.type)
        change.action = "replace" if moved or any(item["field"].split(".")[0] in fixed for item in change.diff) else "update"
        return change


def compute_diff(before: dict, after: dict) -> list[dict]:
    """The fields that differ, with the old value and the new one."""
    diff = []
    for key in sorted({*before, *after}, key=str):
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        if isinstance(old, dict) and isinstance(new, dict):
            diff += [{**item, "field": f"{key}.{item['field']}"} for item in compute_diff(old, new)]
        else:
            diff.append({"field": str(key), "change": "added" if old is None else "removed" if new is None else "modified", "old": old, "new": new})
    return diff


def deletion_order(resources: dict) -> list[str]:
    """What depends on something goes before the thing it depends on."""
    order, seen = [], set()

    def visit(resource_id: str):
        if resource_id in seen:
            return
        seen.add(resource_id)
        for other, data in resources.items():
            if resource_id in data.get("dependencies", []):
                visit(other)
        order.append(resource_id)

    for resource_id in resources:
        visit(resource_id)
    return order
