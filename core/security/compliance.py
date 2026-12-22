"""Compares a template with a few rules of three frameworks, and with rules of your own from a YAML file.

These are the rules that a template can answer. They are a small part of each framework.
"""

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

from core.security.checks import allows_everything, as_list, blocks_public_access, literal_secrets, open_ports, reaches

FRAMEWORKS = {
    "cis_aws": "CIS AWS Foundations Benchmark 7.1",
    "nist_800_53": "NIST SP 800-53 Rev. 5",
    "pci_dss_v4": "PCI DSS 4.0.1",
}
FIREWALLS = ("aws_security_group", "azure_nsg", "gcp_firewall_rule")


@dataclass
class PolicyViolation:
    policy_id: str
    framework: str
    control: str
    severity: str
    resource_id: str
    resource_type: str
    remediation: str = ""


@dataclass
class ComplianceReport:
    framework: str
    name: str = ""
    assessed_at: str = ""
    total_controls: int = 0
    passing: int = 0
    failing: int = 0
    not_applicable: int = 0
    score: float | None = None
    violations: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Policy:
    """`check` gets the resource and the template, and answers whether the rule is met."""

    id: str
    control: str
    severity: str
    types: tuple
    check: Callable
    remediation: str


POLICIES = {
    "cis_aws": (
        Policy("CIS 3.1.4", "Public access to S3 buckets is blocked", "CRITICAL", ("aws_s3_bucket",),
               lambda r, t: r.config.get("acl", "private") == "private" and blocks_public_access(r.config),
               "Set acl to private and turn on the four settings of public_access_block"),
        Policy("CIS 3.2.1", "RDS instances are encrypted", "HIGH", ("aws_rds_instance", "aws_rds_cluster"),
               lambda r, t: r.config.get("storage_encrypted") is True or bool(r.config.get("cluster_identifier")),
               "Set storage_encrypted to true"),
        Policy("CIS 3.2.3", "RDS instances are not public", "CRITICAL", ("aws_rds_instance",),
               lambda r, t: r.config.get("publicly_accessible") is not True,
               "Set publicly_accessible to false"),
        Policy("CIS 6.3 and 6.4", "No security group opens SSH or RDP to the internet", "HIGH", ("aws_security_group",),
               lambda r, t: not reaches(r, 22, 3389),
               "Allow the addresses of your administrators only"),
    ),
    "nist_800_53": (
        Policy("AC-3", "Access to storage is enforced", "HIGH", ("aws_s3_bucket",),
               lambda r, t: r.config.get("acl", "private") == "private" and blocks_public_access(r.config),
               "Make the storage private and give access by role"),
        Policy("AU-12", "Access to storage is logged", "MEDIUM", ("aws_s3_bucket", "gcp_gcs_bucket"),
               lambda r, t: bool(r.config.get("logging")),
               "Send the access log to another bucket"),
        Policy("SC-7", "The boundary lets in only web traffic from the internet", "HIGH", FIREWALLS,
               lambda r, t: all(first == last and first in (80, 443) for first, last in open_ports(r)),
               "Close every port to the internet except 80 and 443"),
        Policy("SC-28(1)", "Data is encrypted where it is stored", "HIGH", ("aws_s3_bucket", "aws_rds_instance", "aws_rds_cluster"),
               lambda r, t: bool(r.config.get("encryption") or r.config.get("storage_encrypted") or r.config.get("cluster_identifier")),
               "Turn on encryption for the bucket or the database"),
    ),
    "pci_dss_v4": (
        Policy("PCI 1.3.1", "Inbound traffic is limited to what is needed", "CRITICAL", FIREWALLS,
               lambda r, t: all(first == last and first in (80, 443) for first, last in open_ports(r)),
               "Close every port to the internet except 80 and 443"),
        # The encryption of a whole disk is not enough for a card number (3.5.1.2), so storage_encrypted answers nothing here.
        Policy("PCI 3.5.1", "Stored card numbers cannot be read", "CRITICAL", ("aws_s3_bucket",),
               lambda r, t: bool(r.config.get("encryption")),
               "Name the encryption of the bucket. In a database, encrypt the number itself and not only the disk"),
        Policy("PCI 7.2", "Roles hold only the rights they need", "HIGH", ("aws_iam_role", "k8s_rbac_role"),
               lambda r, t: not allows_everything([r.config.get("policies"), r.config.get("rules")]),
               "Name the actions and the resources instead of a wildcard"),
        Policy("PCI 8.6.2", "No password is written in a file", "CRITICAL", ("*",),
               lambda r, t: not literal_secrets(r.config),
               "Write a reference such as ${vault.db_password}"),
    ),
}


def values_at(node, path: list):
    """Every value at a path such as containers.security_context.run_as_non_root, through the lists on the way."""
    if isinstance(node, list):
        for item in node or [None]:
            yield from values_at(item, path)
    elif not path:
        yield node
    else:
        yield from values_at(node.get(path[0]) if isinstance(node, dict) else None, path[1:])


def _condition(item: dict) -> Callable:
    """Turns the condition of a policy file into a check."""
    operator, wanted = item.get("operator", "equals"), item.get("value")
    path = str(item.get("field", "")).split(".")
    if operator == "exists":
        return lambda r, t: all(values_at(r.config, path))
    if operator == "equals":
        return lambda r, t: all(value == wanted for value in values_at(r.config, path))
    if operator == "one_of":
        return lambda r, t: all(value in as_list(wanted) for value in values_at(r.config, path))
    if operator == "closed_to_internet":
        return lambda r, t: not reaches(r, *map(int, as_list(wanted)))
    if operator == "has":  # another resource of this type in the same namespace
        return lambda r, t: any(o.type == wanted and o.config.get("namespace") in (r.name, f"${{{r.id}.name}}") for o in t.resources)
    raise ValueError(f"the operator '{operator}' is not known")


class ComplianceEngine:
    def __init__(self):
        self.policies = dict(POLICIES)
        self.names = dict(FRAMEWORKS)

    def load_custom_policy(self, path: str) -> str:
        """Add the rules of a YAML file, and return the name they are reported under."""
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data.get("policies"):
            raise ValueError(f"{path} has no policies")
        key = Path(path).stem
        rules = []
        for item in data["policies"]:
            try:
                rules.append(Policy(str(item["id"]), item["control"], str(item.get("severity", "MEDIUM")).upper(),
                                    tuple(item["resource_types"]), _condition(item["condition"]), item.get("remediation", "")))
            except (KeyError, TypeError) as error:
                raise ValueError(f"a policy in {path} needs id, control, resource_types and condition") from error
        self.policies[key], self.names[key] = tuple(rules), str(data.get("name", key))
        return key

    def assess(self, template, frameworks: list | None = None) -> list[ComplianceReport]:
        unknown = sorted(set(frameworks or []) - set(self.policies))
        if unknown:
            raise ValueError(f"no framework is called {', '.join(unknown)}; there are {', '.join(self.policies)}")
        return [self._assess(template, key) for key in frameworks or self.policies]

    def _assess(self, template, key: str) -> ComplianceReport:
        report = ComplianceReport(key, self.names[key], datetime.now(timezone.utc).isoformat(), len(self.policies[key]))
        for policy in self.policies[key]:
            asked = [r for r in template.resources if "*" in policy.types or r.type in policy.types]
            failed = [r for r in asked if not policy.check(r, template)]
            report.not_applicable += not asked
            report.failing += bool(failed)
            report.passing += bool(asked) and not failed
            report.violations += [
                PolicyViolation(policy.id, key, policy.control, policy.severity, r.id, r.type, policy.remediation) for r in failed
            ]
        if report.passing + report.failing:
            report.score = round(report.passing / (report.passing + report.failing) * 100, 1)
        return report
