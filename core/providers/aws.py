"""The AWS resource types InfraCode knows. A change to an immutable field means the resource is replaced."""

AWS_RESOURCE_SCHEMAS = {
    "aws_vpc": {
        "required": ["cidr_block"],
        "optional": ["enable_dns_support", "enable_dns_hostnames"],
        "immutable": ["cidr_block"],
    },
    "aws_subnet": {
        "required": ["vpc_id", "cidr_block", "availability_zone"],
        "optional": ["map_public_ip_on_launch"],
        "immutable": ["vpc_id", "cidr_block", "availability_zone"],
    },
    "aws_security_group": {
        "required": ["vpc_id", "description"],
        "optional": ["ingress", "egress"],
        "immutable": ["vpc_id", "name", "description"],
    },
    "aws_ec2_instance": {
        "required": ["ami", "instance_type", "subnet_id"],
        "optional": ["key_name", "security_groups", "user_data", "ebs_optimized", "monitoring",
                     "iam_instance_profile", "root_block_device"],
        "immutable": ["ami", "subnet_id"],
    },
    "aws_s3_bucket": {
        "required": ["bucket"],
        "optional": ["acl", "versioning", "encryption", "lifecycle_rules", "cors_rules", "logging", "public_access_block"],
        "immutable": ["bucket"],
    },
    "aws_rds_instance": {
        "required": ["engine", "instance_class"],
        "optional": ["allocated_storage", "engine_version", "db_name", "master_username", "master_password", "multi_az",
                     "storage_encrypted", "kms_key_id", "publicly_accessible", "backup_retention_period",
                     "deletion_protection", "performance_insights_enabled", "monitoring_interval",
                     "vpc_security_group_ids", "db_subnet_group_name", "cluster_identifier"],
        "immutable": ["engine", "storage_encrypted"],
    },
    "aws_rds_cluster": {
        "required": ["engine"],
        "optional": ["engine_version", "db_name", "master_username", "master_password", "storage_encrypted", "kms_key_id",
                     "backup_retention_period", "deletion_protection", "vpc_security_group_ids", "db_subnet_group_name"],
        "immutable": ["engine", "storage_encrypted"],
    },
    "aws_eks_cluster": {
        "required": ["role_arn", "vpc_config"],
        "optional": ["version", "encryption_config", "logging", "endpoint_public_access", "endpoint_private_access",
                     "public_access_cidrs"],
        "immutable": ["name"],
    },
    "aws_lambda_function": {
        "required": ["function_name", "runtime", "role", "handler"],
        "optional": ["code", "memory_size", "timeout", "environment", "vpc_config"],
        "immutable": ["function_name"],
    },
    "aws_iam_role": {
        "required": ["assume_role_policy"],
        "optional": ["description", "policies", "max_session_duration"],
        "immutable": ["name"],
    },
    "aws_load_balancer": {
        "required": ["load_balancer_type", "subnets"],
        "optional": ["security_groups", "internal", "idle_timeout", "access_logs", "listeners"],
        "immutable": ["name", "load_balancer_type"],
    },
}
