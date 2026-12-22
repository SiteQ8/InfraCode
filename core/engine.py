"""Reads a template, works out the order of its resources, and carries a plan through to the state."""

import hashlib
import json
import logging
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from core.plan import PlanEngine
from core.providers import PROVIDERS, check_config

logger = logging.getLogger("infracode.engine")

REFERENCE = re.compile(r"\$\{([^${}]+)\}")
RESERVED = ("type", "provider", "depends_on", "tags", "metadata", "id", "name")


class ResourceAction(Enum):
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    NOOP = "no-op"
    REPLACE = "replace"


@dataclass
class Resource:
    id: str
    type: str
    provider: str
    name: str
    config: dict = field(default_factory=dict)
    dependencies: list = field(default_factory=list)
    tags: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)

    @property
    def settings(self) -> dict:
        """Everything a change to which counts as a change: the fields, the name and the tags."""
        return {**self.config, "name": self.name, **({"tags": self.tags} if self.tags else {})}

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.settings)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "type": self.type,
            "provider": self.provider,
            "name": self.name,
            "config": self.config,
            "dependencies": self.dependencies,
            "tags": self.tags,
            "metadata": self.metadata,
            "fingerprint": self.fingerprint,
        }


def fingerprint(settings: dict) -> str:
    return hashlib.sha256(json.dumps(settings, sort_keys=True, default=str).encode()).hexdigest()[:16]


@dataclass
class InfraTemplate:
    version: str
    name: str
    description: str = ""
    provider: str = ""
    variables: dict = field(default_factory=dict)
    resources: list = field(default_factory=list)
    outputs: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)


class StrictLoader(yaml.SafeLoader):
    """YAML keeps the last of two equal keys and says nothing. A template with two is a mistake."""


def _strict_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise ValueError(f"'{key}' appears twice, on line {key_node.start_mark.line + 1}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _strict_mapping)


def _place(error: Exception) -> str:
    """Where a text stops being YAML or JSON, and why, in one line."""
    if isinstance(error, json.JSONDecodeError):
        return f" at line {error.lineno}, column {error.colno}: {error.msg}"
    mark = getattr(error, "problem_mark", None)
    return f" at line {mark.line + 1}, column {mark.column + 1}: {error.problem}" if mark else f": {error}"


class TemplateParser:
    """Turns YAML or JSON into an InfraTemplate, and puts the values of the variables in it."""

    def parse_file(self, path: str) -> InfraTemplate:
        source = Path(path)
        if not source.exists():
            raise FileNotFoundError(f"there is no file {path}")
        if source.suffix not in (".yaml", ".yml", ".json"):
            raise ValueError(f"{path} is not a YAML or JSON file")
        return self.parse_string(source.read_text(encoding="utf-8"), "json" if source.suffix == ".json" else "yaml", str(source))

    def parse_string(self, content: str, fmt: str = "yaml", source: str = "") -> InfraTemplate:
        try:
            data = json.loads(content) if fmt == "json" else yaml.load(content, Loader=StrictLoader)
        except (yaml.YAMLError, json.JSONDecodeError) as error:
            raise ValueError(f"the template cannot be read{_place(error)}") from error
        if not isinstance(data, dict):
            raise ValueError("a template starts with fields such as name: and resources:")  # noqa: TRY004
        template = InfraTemplate(
            version=str((data.get("infracode") or {}).get("version", data.get("version", "1.0"))),
            name=str(data.get("name", "unnamed")),
            description=data.get("description") or "",
            provider=data.get("provider") or "",
            variables={name: self._variable(item) for name, item in (data.get("variables") or {}).items()},
            outputs=data.get("outputs") or {},
            metadata={"source": source, **(data.get("metadata") or {})},
        )
        raw = data.get("resources") or {}
        items = raw.items() if isinstance(raw, dict) else [(item.get("id", item.get("name", "unnamed")), item) for item in raw]
        template.resources = [self._resource(resource_id, item or {}, template.provider) for resource_id, item in items]
        self._add_references(template)
        return template

    @staticmethod
    def _variable(item: Any) -> dict:
        if not isinstance(item, dict):
            item = {"default": item}
        return {
            "type": item.get("type", "string"),
            "default": item.get("default"),
            "description": item.get("description", ""),
            "required": item.get("required", False),
            "sensitive": item.get("sensitive", False),
            "validation": item.get("validation"),
        }

    @staticmethod
    def _resource(resource_id: str, item: dict, provider: str) -> Resource:
        kind = str(item.get("type", "unknown"))
        known = next((name for name, schemas in PROVIDERS.items() if kind in schemas), provider)
        depends_on = item.get("depends_on") or []
        return Resource(
            id=str(resource_id),
            type=kind,
            provider=item.get("provider") or known,
            name=str(item.get("name", resource_id)),
            config={key: value for key, value in item.items() if key not in RESERVED},
            dependencies=[depends_on] if isinstance(depends_on, str) else list(depends_on),
            tags=item.get("tags") or {},
            metadata=item.get("metadata") or {},
        )

    @staticmethod
    def _add_references(template: InfraTemplate):
        """${main-vpc.vpc_id} makes a resource depend on main-vpc, with or without depends_on."""
        ids = {resource.id for resource in template.resources}
        for resource in template.resources:
            for owner in sorted({reference.split(".")[0] for reference in references(resource.settings)}):
                if owner in ids and owner != resource.id and owner not in resource.dependencies:
                    resource.dependencies.append(owner)

    def interpolate_variables(self, template: InfraTemplate, values: dict | None = None, partial: bool = False) -> InfraTemplate:
        """Put the values given, or the defaults, in place of ${var.name}. With partial, what is missing stays a reference."""
        values = dict(values or {})
        unknown = sorted(set(values) - set(template.variables))
        if unknown:
            raise ValueError(f"the template has no variable {', '.join(unknown)}")
        missing = [name for name, item in template.variables.items() if item["required"] and values.get(name, item["default"]) is None]
        if missing and not partial:
            raise ValueError(f"a value is needed for {', '.join(missing)}")
        known = {}
        for name, item in template.variables.items():
            value = values.get(name, item["default"])
            if value is None or item["sensitive"]:
                continue  # a sensitive value stays a reference, so it never reaches the plan or the state
            if item["validation"] and not re.fullmatch(str(item["validation"]), str(value)):
                raise ValueError(f"the value of {name} does not match {item['validation']}")
            known[name] = convert(value, item["type"], name)
        for resource in template.resources:
            resource.config = self._fill(resource.config, known)
            resource.tags = self._fill(resource.tags, known)
            resource.name = str(self._fill(resource.name, known))
        template.outputs = self._fill(template.outputs, known)
        return template

    def _fill(self, item: Any, known: dict) -> Any:
        if isinstance(item, dict):
            return {key: self._fill(value, known) for key, value in item.items()}
        if isinstance(item, list):
            return [self._fill(value, known) for value in item]
        if not isinstance(item, str):
            return item
        whole = REFERENCE.fullmatch(item)
        if whole:  # a number stays a number
            return self._value(whole.group(1), known)
        return REFERENCE.sub(lambda match: str(self._value(match.group(1), known)), item)

    @staticmethod
    def _value(reference: str, known: dict) -> Any:
        scope, _, name = reference.partition(".")
        if scope == "var" and name in known:
            return known[name]
        if scope == "env":
            return os.environ.get(name, "")
        return f"${{{reference}}}"


def convert(value: Any, kind: str, name: str) -> Any:
    if kind == "number" and isinstance(value, str):
        try:
            return float(value) if "." in value else int(value)
        except ValueError as error:
            raise ValueError(f"the value of {name} is not a number") from error
    if kind == "bool" and isinstance(value, str):
        if value.lower() not in ("true", "false"):
            raise ValueError(f"the value of {name} is not true or false")
        return value.lower() == "true"
    return value


def references(item: Any) -> list[str]:
    return REFERENCE.findall(json.dumps(item, default=str))


class DependencyGraph:
    """The order of the resources. What stands in one layer does not depend on the rest of it."""

    def __init__(self):
        self._needs: dict[str, set[str]] = {}
        self._needed_by: dict[str, set[str]] = defaultdict(set)

    def add_resource(self, resource: Resource):
        self._needs[resource.id] = set(resource.dependencies)
        for other in resource.dependencies:
            self._needed_by[other].add(resource.id)

    def topological_sort(self) -> list[list[str]]:
        for resource_id, needs in self._needs.items():
            for other in sorted(needs - set(self._needs)):
                raise ValueError(f"'{resource_id}' depends on '{other}', which is not in the template")
        waiting = {resource_id: len(needs) for resource_id, needs in self._needs.items()}
        layers, layer = [], sorted(resource_id for resource_id, count in waiting.items() if count == 0)
        while layer:
            layers.append(layer)
            following = []
            for resource_id in layer:
                del waiting[resource_id]
                for other in self._needed_by[resource_id]:
                    waiting[other] -= 1
                    if waiting[other] == 0:
                        following.append(other)
            layer = sorted(following)
        if waiting:
            raise ValueError(f"Circular dependency between {', '.join(sorted(waiting))}")
        return layers

    def get_execution_order(self) -> list[str]:
        return [resource_id for layer in self.topological_sort() for resource_id in layer]

    def get_dependents(self, resource_id: str) -> set[str]:
        return self._needed_by.get(resource_id, set())

    def get_dependencies(self, resource_id: str) -> set[str]:
        return self._needs.get(resource_id, set())


def graph_of(template: InfraTemplate) -> DependencyGraph:
    graph = DependencyGraph()
    for resource in template.resources:
        graph.add_resource(resource)
    return graph


class InfraEngine:
    """Loads a template, checks it, plans it and applies the plan.

    Without a provider in provider_registry nothing is created anywhere: apply writes to the state what
    a provider would have done.
    """

    def __init__(self, state_manager=None, provider_registry: dict | None = None):
        self.parser = TemplateParser()
        self.state_manager = state_manager
        self.provider_registry = provider_registry or {}

    def load_template(self, path: str, variables: dict | None = None, partial: bool = False) -> InfraTemplate:
        return self.parser.interpolate_variables(self.parser.parse_file(path), variables, partial)

    def load_string(self, content: str, fmt: str = "yaml", variables: dict | None = None, partial: bool = False) -> InfraTemplate:
        return self.parser.interpolate_variables(self.parser.parse_string(content, fmt), variables, partial)

    def validate_template(self, template: InfraTemplate) -> list[dict]:
        """Every mistake that can be found without asking a cloud."""
        issues = []
        if not template.resources:
            issues.append({"level": "warning", "resource": "", "message": "the template has no resources"})
        ids = [resource.id for resource in template.resources]
        for resource in template.resources:
            found = check_config(resource.type, resource.config)
            for reference in sorted(set(references(resource.settings))):
                scope, _, name = reference.partition(".")
                if scope == "var" and name not in template.variables:
                    found.append({"level": "error", "message": f"the variable '{name}' is not defined"})
                elif scope not in ("var", "env", "vault") and scope not in ids:
                    found.append({"level": "error", "message": f"'${{{reference}}}' points to a resource that is not in the template"})
            if ids.count(resource.id) > 1:
                found.append({"level": "error", "message": "two resources have this name"})
            issues += [{"level": item["level"], "resource": resource.id, "message": item["message"]} for item in found]
        try:
            graph_of(template).topological_sort()
        except ValueError as error:
            issues.append({"level": "error", "resource": "", "message": str(error)})
        return issues

    def plan(self, template: InfraTemplate) -> dict:
        current = self.state_manager.get_resources() if self.state_manager else {}
        plan = PlanEngine().generate_plan(template.resources, current, template.name)
        order = {resource_id: index for index, resource_id in enumerate(graph_of(template).get_execution_order())}
        needs = {resource.id: resource.dependencies for resource in template.resources}
        actions = [
            {
                "resource_id": change.resource_id,
                "resource_type": change.resource_type,
                "action": change.action,
                "provider": change.provider,
                "config": change.after if change.after is not None else change.before,
                "dependencies": needs.get(change.resource_id, []),
            }
            for change in plan.changes
        ]
        # what the template asks for in the order it needs, then what has to go
        actions.sort(key=lambda action: order.get(action["resource_id"], len(order)))
        return {"template": template.name, "version": template.version, "actions": actions, "summary": plan.summary, "plan": plan}

    def apply(self, plan: dict, auto_approve: bool = False) -> dict:
        if not auto_approve:
            raise PermissionError("the plan has to be approved first")
        results = {"status": "success", "resources": [], "errors": []}
        failed = set()
        for action in plan["actions"]:
            resource_id = action["resource_id"]
            if action["action"] == ResourceAction.NOOP.value:
                continue
            blocked = failed.intersection(action["dependencies"])
            try:
                if blocked:
                    raise RuntimeError(f"left out, because {', '.join(sorted(blocked))} failed")
                results["resources"].append(self._execute(action))
            except Exception as error:  # noqa: BLE001, one resource must not stop the ones that do not need it
                logger.error("%s of %s failed: %s", action["action"], resource_id, error)
                failed.add(resource_id)
                results["errors"].append({"resource_id": resource_id, "action": action["action"], "error": str(error)})
                results["status"] = "partial_failure"
        if self.state_manager and results["resources"]:
            self.state_manager.save()
        return results

    def _execute(self, action: dict) -> dict:
        resource_id, kind, what, config = action["resource_id"], action["resource_type"], action["action"], action["config"]
        provider = self.provider_registry.get(action["provider"])
        answer = {}
        if provider:
            if what in (ResourceAction.DELETE.value, ResourceAction.REPLACE.value):
                answer = provider.delete(resource_id, kind)
            if what in (ResourceAction.CREATE.value, ResourceAction.REPLACE.value):
                answer = provider.create(resource_id, kind, config)
            elif what == ResourceAction.UPDATE.value:
                answer = provider.update(resource_id, kind, config)
        record = {
            "type": kind,
            "provider": action["provider"],
            "status": "active" if provider else "recorded",
            "config": config,
            "dependencies": action["dependencies"],
            "outputs": (answer or {}).get("outputs", {}),
        }
        if self.state_manager:
            if what == ResourceAction.DELETE.value:
                self.state_manager.remove_resource(resource_id)
            else:
                self.state_manager.set_resource(resource_id, record, fingerprint(config))
        return {"resource_id": resource_id, "action": what, **record}
