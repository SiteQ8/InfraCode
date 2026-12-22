"""The Azure resource types InfraCode knows. A change to an immutable field means the resource is replaced."""

AZURE_RESOURCE_SCHEMAS = {
    "azure_resource_group": {
        "required": ["location"],
        "optional": [],
        "immutable": ["name", "location"],
    },
    "azure_virtual_network": {
        "required": ["resource_group", "address_space"],
        "optional": ["location", "subnets", "dns_servers"],
        "immutable": ["name", "resource_group"],
    },
    "azure_subnet": {
        "required": ["resource_group", "virtual_network", "address_prefix"],
        "optional": ["nsg_id", "route_table_id", "service_endpoints"],
        "immutable": ["name", "resource_group", "virtual_network"],
    },
    "azure_nsg": {
        "required": ["resource_group", "location"],
        "optional": ["rules"],
        "immutable": ["name", "resource_group"],
    },
    "azure_virtual_machine": {
        "required": ["resource_group", "location", "vm_size", "image"],
        "optional": ["admin_username", "admin_password", "ssh_key", "os_disk", "data_disks", "network_interfaces"],
        "immutable": ["name", "resource_group", "location"],
    },
    "azure_storage_account": {
        "required": ["resource_group", "location", "sku"],
        "optional": ["kind", "access_tier", "https_only", "encryption", "network_rules", "public_blob_access"],
        "immutable": ["name", "resource_group", "location"],
    },
    "azure_aks_cluster": {
        "required": ["resource_group", "location", "dns_prefix", "node_pools"],
        "optional": ["kubernetes_version", "network_profile", "identity", "public_cluster"],
        "immutable": ["name", "resource_group", "dns_prefix"],
    },
    "azure_sql_database": {
        "required": ["server_name", "resource_group"],
        "optional": ["sku", "max_size_gb", "collation", "zone_redundant"],
        "immutable": ["name", "server_name"],
    },
    "azure_key_vault": {
        "required": ["resource_group", "location", "tenant_id"],
        "optional": ["sku", "access_policies", "network_acls", "soft_delete", "purge_protection"],
        "immutable": ["name", "resource_group"],
    },
}
