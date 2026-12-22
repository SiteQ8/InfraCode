"""Ready arrangements of servers and containers, as resources for a template."""



def web_servers(name: str, ami: str, subnet_refs: list, count: int = 2, instance_type: str = "t3.medium",
                sg_refs: list | None = None, tags: dict | None = None) -> dict:
    """The same server a number of times, spread over the subnets, with an encrypted disk."""
    return {f"{name}-web-{i + 1}": {
        "type": "aws_ec2_instance",
        "ami": ami,
        "instance_type": instance_type,
        "subnet_id": subnet_refs[i % len(subnet_refs)],
        "security_groups": list(sg_refs or []),
        "monitoring": True,
        "ebs_optimized": True,
        "root_block_device": {"volume_size": 20, "volume_type": "gp3", "encrypted": True},
        "tags": {"Role": "web", **(tags or {})},
    } for i in range(count)}


def kubernetes_deployment(name: str, image: str, replicas: int = 3, port: int = 8080, cpu_limit: str = "500m",
                          memory_limit: str = "512Mi", namespace: str = "default") -> dict:
    """A deployment that does not run as root, and the service in front of it."""
    return {
        f"{name}-deployment": {
            "type": "k8s_deployment",
            "name": name,
            "namespace": namespace,
            "replicas": replicas,
            "labels": {"app": name},
            "containers": [{
                "name": name,
                "image": image,
                "ports": [{"container_port": port}],
                "resources": {
                    "limits": {"cpu": cpu_limit, "memory": memory_limit},
                    "requests": {"cpu": "100m", "memory": "128Mi"},
                },
                "security_context": {"run_as_non_root": True, "read_only_root_filesystem": True, "allow_privilege_escalation": False},
                "liveness_probe": {"http_get": {"path": "/health", "port": port}, "initial_delay_seconds": 15},
                "readiness_probe": {"http_get": {"path": "/ready", "port": port}, "initial_delay_seconds": 5},
            }],
            "strategy": {"type": "RollingUpdate", "max_unavailable": 1, "max_surge": 1},
        },
        f"{name}-service": {
            "type": "k8s_service",
            "name": f"{name}-svc",
            "namespace": namespace,
            "service_type": "ClusterIP",
            "ports": [{"port": 80, "target_port": port, "protocol": "TCP"}],
            "selector": {"app": name},
            "depends_on": [f"{name}-deployment"],
        },
    }
