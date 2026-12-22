"""What InfraCode knows about each resource type, and the interface for a provider that acts on a real platform."""

import ipaddress
from abc import ABC, abstractmethod

from core.providers.aws import AWS_RESOURCE_SCHEMAS
from core.providers.azure import AZURE_RESOURCE_SCHEMAS
from core.providers.gcp import GCP_RESOURCE_SCHEMAS
from core.providers.kubernetes import K8S_RESOURCE_SCHEMAS

PROVIDERS = {
    "aws": AWS_RESOURCE_SCHEMAS,
    "azure": AZURE_RESOURCE_SCHEMAS,
    "gcp": GCP_RESOURCE_SCHEMAS,
    "kubernetes": K8S_RESOURCE_SCHEMAS,
}
SCHEMAS = {name: schema for schemas in PROVIDERS.values() for name, schema in schemas.items()}

# Fields that hold a network range, checked when they hold a value and not a reference
RANGES = {
    "aws_vpc": "cidr_block",
    "aws_subnet": "cidr_block",
    "azure_virtual_network": "address_space",
    "azure_subnet": "address_prefix",
    "gcp_subnet": "ip_cidr_range",
}


class BaseProvider(ABC):
    """Subclass this to act on a real platform, and give it to InfraEngine in provider_registry.

    InfraCode ships without one, so apply only records what a provider would have done.
    """

    @abstractmethod
    def create(self, resource_id: str, resource_type: str, config: dict) -> dict:
        """Create the resource and return what should be kept in the state."""

    @abstractmethod
    def update(self, resource_id: str, resource_type: str, config: dict) -> dict:
        """Change the resource and return what should be kept in the state."""

    @abstractmethod
    def delete(self, resource_id: str, resource_type: str) -> dict:
        """Delete the resource."""


def immutable_fields(resource_type: str) -> list[str]:
    return SCHEMAS.get(resource_type, {}).get("immutable", [])


def check_config(resource_type: str, config: dict) -> list[dict]:
    """Compare a resource with its type. A missing field is an error, a field that is not known is a warning."""
    schema = SCHEMAS.get(resource_type)
    if schema is None:
        return [{"level": "error", "message": f"the type '{resource_type}' is not known"}]
    issues = [
        {"level": "error", "message": f"'{name}' is missing"}
        for name in schema["required"]
        if config.get(name) in (None, "")
    ]
    known = {*schema["required"], *schema["optional"]}
    issues += [{"level": "warning", "message": f"'{name}' is not a field of {resource_type}"} for name in config if name not in known]
    for value in _as_list(config.get(RANGES.get(resource_type, ""))):
        if "${" not in str(value) and not _is_range(value):
            issues.append({"level": "error", "message": f"'{value}' is not a network range"})
    bucket = str(config.get("bucket", ""))
    if resource_type == "aws_s3_bucket" and bucket and "${" not in bucket and not 3 <= len(bucket) <= 63:
        issues.append({"level": "error", "message": "the name of a bucket has 3 to 63 characters"})
    if resource_type == "aws_rds_instance" and not str(config.get("engine", "")).startswith("aurora") and not config.get("allocated_storage"):
        issues.append({"level": "error", "message": "'allocated_storage' is missing"})
    return issues


def _as_list(value) -> list:
    return value if isinstance(value, list) else [] if value is None else [value]


def _is_range(value) -> bool:
    try:
        ipaddress.ip_network(str(value), strict=True)
        return True
    except ValueError:
        return False
