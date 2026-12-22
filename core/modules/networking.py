"""Ready arrangements of a network, as resources for a template."""

import ipaddress


def vpc_with_subnets(name: str, cidr: str = "10.0.0.0/16", availability_zones: list | None = None, public_subnets: int = 2,
                     private_subnets: int = 2, tags: dict | None = None) -> dict:
    """An AWS network with public and private subnets, a /24 each, spread over the zones."""
    zones = availability_zones or ["us-east-1a", "us-east-1b"]
    ranges = list(ipaddress.ip_network(cidr).subnets(new_prefix=24))
    resources = {f"{name}-vpc": {
        "type": "aws_vpc", "cidr_block": cidr, "enable_dns_support": True, "enable_dns_hostnames": True, "tags": dict(tags or {}),
    }}
    for tier, count, offset in (("public", public_subnets, 0), ("private", private_subnets, 10)):
        for i in range(count):
            resources[f"{name}-{tier}-{i + 1}"] = {
                "type": "aws_subnet",
                "vpc_id": f"${{{name}-vpc.vpc_id}}",
                "cidr_block": str(ranges[offset + i]),
                "availability_zone": zones[i % len(zones)],
                "map_public_ip_on_launch": tier == "public",
                "tags": {"Tier": tier, **(tags or {})},
            }
    return resources


def security_group_web(name: str, vpc_ref: str, tags: dict | None = None) -> dict:
    """HTTP and HTTPS from everywhere, and nothing else."""
    return {f"{name}-web-sg": {
        "type": "aws_security_group",
        "description": "HTTP and HTTPS to the web tier",
        "vpc_id": vpc_ref,
        "ingress": [{"from_port": port, "to_port": port, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]} for port in (80, 443)],
        "egress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}],
        "tags": dict(tags or {}),
    }}


def security_group_database(name: str, vpc_ref: str, app_sg_ref: str, port: int = 5432) -> dict:
    """The port of the database, from the application tier only."""
    return {f"{name}-db-sg": {
        "type": "aws_security_group",
        "description": "The database, from the application tier only",
        "vpc_id": vpc_ref,
        "ingress": [{"from_port": port, "to_port": port, "protocol": "tcp", "source_security_group": app_sg_ref}],
        "egress": [],
    }}
