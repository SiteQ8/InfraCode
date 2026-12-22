"""Ready arrangements of storage, as resources for a template."""


BLOCKED = {"block_public_acls": True, "block_public_policy": True, "ignore_public_acls": True, "restrict_public_buckets": True}


def secure_s3_bucket(name: str, versioning: bool = True, encryption: str = "aws:kms", tags: dict | None = None) -> dict:
    """A private bucket with encryption, versions and an access log. Old files move to cheaper storage."""
    return {f"{name}-bucket": {
        "type": "aws_s3_bucket",
        "bucket": name,
        "acl": "private",
        "versioning": {"enabled": versioning},
        "encryption": {"sse_algorithm": encryption},
        "public_access_block": dict(BLOCKED),
        "logging": {"target_bucket": f"{name}-logs"},
        "lifecycle_rules": [
            {"id": "after-90-days", "status": "Enabled", "transition": {"days": 90, "storage_class": "STANDARD_IA"}},
            {"id": "after-a-year", "status": "Enabled", "transition": {"days": 365, "storage_class": "GLACIER"}},
        ],
        "tags": dict(tags or {}),
    }}


def azure_storage_hardened(name: str, resource_group: str, location: str = "eastus", tags: dict | None = None) -> dict:
    """An Azure storage account that takes HTTPS only and refuses networks nobody named."""
    return {f"{name}-storage": {
        "type": "azure_storage_account",
        "name": name,
        "resource_group": resource_group,
        "location": location,
        "sku": "Standard_GRS",
        "kind": "StorageV2",
        "access_tier": "Hot",
        "https_only": True,
        "public_blob_access": False,
        "network_rules": {"default_action": "Deny", "bypass": ["AzureServices"]},
        "tags": dict(tags or {}),
    }}
