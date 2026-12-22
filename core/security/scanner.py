"""Looks through a template for twelve mistakes that lead to incidents."""

from collections.abc import Callable
from dataclasses import asdict, dataclass, field

from core.security.checks import blocks_public_access, literal_secrets, open_ports, reaches, runs_as_root

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
COST = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 5, "LOW": 1}


@dataclass
class Finding:
    rule_id: str
    severity: str
    resource_id: str
    resource_type: str
    title: str
    description: str
    remediation: str = ""
    cwe: str = ""
    framework_refs: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    """`check` gets the resource and the whole template, and answers whether the mistake is there."""

    id: str
    title: str
    severity: str
    types: tuple
    check: Callable
    why: str
    fix: str
    cwe: str = ""
    refs: tuple = ()


def _without_policy(resource, template) -> bool:
    return not any(
        other.type == "k8s_network_policy" and other.config.get("namespace") in (resource.name, f"${{{resource.id}.name}}")
        for other in template.resources
    )


def _public_cluster(resource, template) -> bool:
    if resource.type == "aws_eks_cluster":
        ranges = resource.config.get("public_access_cidrs")
        return resource.config.get("endpoint_public_access", True) is not False and (not ranges or "0.0.0.0/0" in ranges)
    return resource.config.get("public_cluster", True) is not False


RULES = (
    Rule(
        "SEC001", "The bucket is open to the public", "CRITICAL", ("aws_s3_bucket",),
        lambda r, t: str(r.config.get("acl", "")).startswith("public-") or not blocks_public_access(r.config) and r.config.get("acl", "private") != "private",
        "Anyone who has the address can read the files, and with public-read-write can change them.",
        "Set acl to private and turn on the four settings of public_access_block.",
        "CWE-284", ("CIS AWS 3.1.4", "NIST AC-3", "PCI DSS 1.4.4"),
    ),
    Rule(
        "SEC002", "The bucket does not say how it is encrypted", "MEDIUM", ("aws_s3_bucket",),
        lambda r, t: not r.config.get("encryption"),
        "S3 encrypts new objects with a key of its own. With a KMS key you decide who can decrypt them, and you can see when.",
        "Name the algorithm, and use aws:kms for data that matters.",
        "CWE-311", ("NIST SC-28(1)", "PCI DSS 3.5.1"),
    ),
    Rule(
        "SEC003", "Every port is open to the internet", "CRITICAL", ("aws_security_group", "azure_nsg", "gcp_firewall_rule"),
        lambda r, t: any(first <= 0 and last >= 65535 or last - first >= 60000 for first, last in open_ports(r)),
        "Whatever runs behind this rule can be reached, including what nobody meant to publish.",
        "Name the ports that are needed, and the networks that may reach them.",
        "CWE-284", ("CIS AWS 6.3 and 6.4", "NIST SC-7", "PCI DSS 1.3.1"),
    ),
    Rule(
        "SEC004", "SSH or RDP is open to the internet", "HIGH", ("aws_security_group", "azure_nsg", "gcp_firewall_rule"),
        lambda r, t: reaches(r, 22, 3389),
        "Programs look for these two ports all day, and try passwords on every one they find.",
        "Allow the addresses of your administrators only, or go through a bastion.",
        "CWE-284", ("CIS AWS 6.3 and 6.4", "NIST AC-17(3)", "PCI DSS 1.3.1"),
    ),
    Rule(
        "SEC005", "The database is not encrypted", "HIGH", ("aws_rds_instance", "aws_rds_cluster"),
        lambda r, t: r.config.get("storage_encrypted") is not True and not r.config.get("cluster_identifier"),
        "Its disks, its snapshots and its copies can be read by whoever gets hold of them.",
        "Set storage_encrypted to true. It cannot be turned on later, so the database is created again.",
        "CWE-311", ("CIS AWS 3.2.1", "NIST SC-28(1)"),
    ),
    Rule(
        "SEC006", "The database can be reached from the internet", "CRITICAL", ("aws_rds_instance",),
        lambda r, t: r.config.get("publicly_accessible") is True,
        "The only thing between the data and the internet is a password.",
        "Set publicly_accessible to false, and let the application in through its security group.",
        "CWE-284", ("CIS AWS 3.2.3", "NIST SC-7", "PCI DSS 1.4.4"),
    ),
    Rule(
        "SEC007", "The database stands in one zone", "MEDIUM", ("aws_rds_instance",),
        lambda r, t: r.config.get("multi_az") is not True and not r.config.get("cluster_identifier"),
        "When that zone fails, the database is down until it comes back.",
        "Set multi_az to true for anything that matters.",
        "", ("CIS AWS 3.2.4", "NIST CP-10"),
    ),
    Rule(
        "SEC008", "The cluster is managed from the internet", "HIGH", ("aws_eks_cluster", "azure_aks_cluster", "gcp_gke_cluster"),
        _public_cluster,
        "Anyone can knock on the API that controls every container in the cluster.",
        "Turn off the public endpoint, or limit it to the addresses you know.",
        "CWE-284", ("NIST SC-7",),
    ),
    Rule(
        "SEC009", "A container may run as root", "HIGH", ("k8s_deployment",),
        lambda r, t: runs_as_root(r.config),
        "If somebody breaks out of the container, they are root on the machine under it.",
        "Set run_as_non_root to true, or run_as_user to a number above 0.",
        "CWE-250", ("CIS Kubernetes 5.2.7", "NIST AC-6"),
    ),
    Rule(
        "SEC010", "The namespace has no network policy", "MEDIUM", ("k8s_namespace",),
        _without_policy,
        "Every pod can talk to every other, so one that is taken over reaches them all.",
        "Add a k8s_network_policy for this namespace that names who may come in.",
        "CWE-284", ("CIS Kubernetes 5.3.2", "NIST SC-7"),
    ),
    Rule(
        "SEC011", "The storage account accepts HTTP", "MEDIUM", ("azure_storage_account",),
        lambda r, t: r.config.get("https_only") is False,
        "Files and keys cross the network where they can be read.",
        "Set https_only to true.",
        "CWE-319", ("NIST SC-8(1)", "PCI DSS 4.2.1"),
    ),
    Rule(
        "SEC012", "A password or a key is written in the template", "CRITICAL", ("*",),
        lambda r, t: bool(literal_secrets(r.config)),
        "Everyone who can read the file has it, and so does the history of the repository.",
        "Write a reference such as ${vault.db_password}, and change the secret that was exposed.",
        "CWE-798", ("NIST IA-5(7)", "PCI DSS 8.6.2"),
    ),
)


class SecurityScanner:
    def __init__(self, custom_rules: tuple = ()):
        self.rules = (*RULES, *custom_rules)

    def scan_template(self, template) -> list[Finding]:
        findings = [finding for resource in template.resources for finding in self.scan_resource(resource, template)]
        return sorted(findings, key=lambda finding: SEVERITIES.index(finding.severity))

    def scan_resource(self, resource, template=None) -> list[Finding]:
        from core.engine import InfraTemplate
        template = template or InfraTemplate("1.0", resource.id, resources=[resource])
        return [
            Finding(rule.id, rule.severity, resource.id, resource.type, rule.title, rule.why, rule.fix, rule.cwe, list(rule.refs))
            for rule in self.rules
            if ("*" in rule.types or resource.type in rule.types) and rule.check(resource, template)
        ]

    def scan_config(self, resource_id: str, resource_type: str, config: dict) -> list[Finding]:
        """One resource, given as a dictionary."""
        from core.engine import Resource
        return self.scan_resource(Resource(resource_id, resource_type, "", resource_id, config))

    @staticmethod
    def generate_report(findings: list[Finding]) -> dict:
        counts = {level: sum(finding.severity == level for finding in findings) for level in SEVERITIES}
        return {
            "total_findings": len(findings),
            "severity_breakdown": counts,
            "findings": [finding.to_dict() for finding in findings],
            "pass": not counts["CRITICAL"] and not counts["HIGH"],
            "score": max(0, 100 - sum(COST[level] * count for level, count in counts.items())),
        }
