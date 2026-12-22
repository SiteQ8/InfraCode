"""Ready arrangements of a database, as resources for a template. The password is always a reference to the vault."""


LOGIN = {"master_username": "${vault.db_username}", "master_password": "${vault.db_password}"}


def rds_postgres(name: str, instance_class: str = "db.t3.medium", allocated_storage: int = 100, multi_az: bool = True,
                 subnet_group: str = "", sg_refs: list | None = None, tags: dict | None = None) -> dict:
    """PostgreSQL on RDS: encrypted, private, and with 30 days of backups."""
    return {f"{name}-rds": {
        "type": "aws_rds_instance",
        "engine": "postgres",
        "instance_class": instance_class,
        "allocated_storage": allocated_storage,
        "storage_encrypted": True,
        "publicly_accessible": False,
        "multi_az": multi_az,
        "db_name": name.replace("-", "_"),
        **LOGIN,
        "backup_retention_period": 30,
        "deletion_protection": True,
        "db_subnet_group_name": subnet_group,
        "vpc_security_group_ids": list(sg_refs or []),
        "tags": dict(tags or {}),
    }}


def aurora_cluster(name: str, engine: str = "aurora-postgresql", instance_count: int = 2, instance_class: str = "db.r6g.large",
                   tags: dict | None = None) -> dict:
    """An Aurora cluster: the first instance writes, the rest read."""
    cluster = f"{name}-aurora"
    resources = {cluster: {
        "type": "aws_rds_cluster",
        "engine": engine,
        **LOGIN,
        "storage_encrypted": True,
        "backup_retention_period": 35,
        "deletion_protection": True,
        "tags": dict(tags or {}),
    }}
    for i in range(instance_count):
        role = "writer" if i == 0 else "reader"
        resources[f"{cluster}-{role}-{i + 1}"] = {
            "type": "aws_rds_instance",
            "engine": engine,
            "instance_class": instance_class,
            "cluster_identifier": f"${{{cluster}.id}}",
            "publicly_accessible": False,
            "tags": {"Role": role, **(tags or {})},
        }
    return resources
