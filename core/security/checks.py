"""Questions about a resource that more than one rule asks."""

import re

EVERYONE = {"0.0.0.0/0", "::/0", "*", "internet", "any"}
SECRET_NAMES = re.compile(r"(password|passwd|secret|token|api_?key|access_?key|private_?key)$", re.IGNORECASE)
SECRET_VALUES = (
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
)


def as_list(value) -> list:
    return value if isinstance(value, list) else [] if value is None else [value]


def open_ports(resource) -> list[tuple[int, int]]:
    """The ranges of ports that the internet can reach, for a security group, an NSG or a firewall rule."""
    config, found = resource.config, []
    if resource.type == "gcp_firewall_rule":
        if str(config.get("direction", "INGRESS")).upper() != "INGRESS" or not EVERYONE & set(map(str, as_list(config.get("source_ranges")))):
            return []
        for rule in as_list(config.get("allowed")):
            found += [port_range(port) for port in as_list(rule.get("ports")) or ["*"]]
        return found
    for rule in as_list(config.get("ingress", config.get("rules"))):
        if not isinstance(rule, dict) or str(rule.get("access", "Allow")).lower() == "deny" or str(rule.get("direction", "Inbound")).lower() != "inbound":
            continue
        sources = [*as_list(rule.get("cidr_blocks")), *as_list(rule.get("ipv6_cidr_blocks")), *as_list(rule.get("source_address_prefix")), *as_list(rule.get("source"))]
        if not EVERYONE & {str(source).lower() for source in sources}:
            continue
        if "destination_port_range" in rule or "port" in rule:
            found += [port_range(port) for port in as_list(rule.get("destination_port_range", rule.get("port")))]
        elif str(rule.get("protocol", "")) in ("-1", "all") or "from_port" not in rule:
            found.append((0, 65535))
        else:
            found.append((int(rule["from_port"]), int(rule.get("to_port", rule["from_port"]))))
    return found


def port_range(value) -> tuple[int, int]:
    text = str(value)
    if text in ("*", "-1", "all"):
        return 0, 65535
    first, _, last = text.partition("-")
    return int(first), int(last or first)


def reaches(resource, *ports: int) -> bool:
    return any(first <= port <= last for first, last in open_ports(resource) for port in ports)


def blocks_public_access(config: dict) -> bool:
    block = config.get("public_access_block")
    wanted = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    return block is True or (isinstance(block, dict) and all(block.get(name) is True for name in wanted))


def runs_as_root(config: dict) -> bool:
    for container in as_list(config.get("containers")):
        context = container.get("security_context") or {}
        if context.get("run_as_user") == 0 or (context.get("run_as_non_root") is not True and not context.get("run_as_user")):
            return True
    return False


def literal_secrets(item, name: str = "") -> list[str]:
    """Where a password or a key is written out. A reference such as ${vault.db_password} is fine."""
    if isinstance(item, dict):
        return [place for key, value in item.items() for place in literal_secrets(value, f"{name}.{key}".lstrip("."))]
    if isinstance(item, list):
        return [place for value in item for place in literal_secrets(value, name)]
    if not isinstance(item, str) or not item or "${" in item:
        return []
    return [name] if SECRET_NAMES.search(name) or any(pattern.search(item) for pattern in SECRET_VALUES) else []


def allows_everything(item) -> bool:
    """A wildcard standing alone where a role lists actions, verbs or resources."""
    if isinstance(item, dict):
        return any(
            (str(key).lower() in ("action", "actions", "resource", "resources", "verbs") and "*" in as_list(value)) or allows_everything(value)
            for key, value in item.items()
        )
    return isinstance(item, list) and any(allows_everything(value) for value in item)
