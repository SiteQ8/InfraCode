"""The Google Cloud resource types InfraCode knows. A change to an immutable field means the resource is replaced."""

GCP_RESOURCE_SCHEMAS = {
    "gcp_vpc_network": {
        "required": [],
        "optional": ["auto_create_subnetworks", "routing_mode", "description"],
        "immutable": ["name"],
    },
    "gcp_subnet": {
        "required": ["network", "region", "ip_cidr_range"],
        "optional": ["private_ip_google_access", "secondary_ip_ranges"],
        "immutable": ["name", "network", "region"],
    },
    "gcp_compute_instance": {
        "required": ["machine_type", "zone", "boot_disk"],
        "optional": ["network_interfaces", "service_account", "labels"],
        "immutable": ["name", "zone"],
    },
    "gcp_gcs_bucket": {
        "required": ["location"],
        "optional": ["storage_class", "versioning", "lifecycle_rules", "encryption", "cors", "labels", "logging",
                     "public_access_prevention"],
        "immutable": ["name", "location"],
    },
    "gcp_cloud_sql": {
        "required": ["database_version", "region", "tier"],
        "optional": ["disk_size", "disk_type", "backup_configuration", "ip_configuration", "labels"],
        "immutable": ["name", "database_version", "region"],
    },
    "gcp_gke_cluster": {
        "required": ["location", "node_pools"],
        "optional": ["network", "subnetwork", "cluster_ipv4_cidr", "master_auth", "labels", "public_cluster"],
        "immutable": ["name", "location"],
    },
    "gcp_firewall_rule": {
        "required": ["network", "direction"],
        "optional": ["allowed", "denied", "source_ranges", "target_tags", "priority"],
        "immutable": ["name", "network", "direction"],
    },
    "gcp_cloud_function": {
        "required": ["runtime", "entry_point", "source"],
        "optional": ["memory", "timeout", "environment_variables", "trigger", "labels"],
        "immutable": ["name"],
    },
}
