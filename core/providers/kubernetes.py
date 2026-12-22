"""The Kubernetes resource types InfraCode knows. A change to an immutable field means the resource is replaced."""

K8S_RESOURCE_SCHEMAS = {
    "k8s_namespace": {
        "required": [],
        "optional": ["labels", "annotations"],
        "immutable": ["name"],
    },
    "k8s_deployment": {
        "required": ["namespace", "replicas", "containers"],
        "optional": ["labels", "annotations", "strategy", "node_selector", "tolerations", "affinity", "volumes", "service_account"],
        "immutable": ["name", "namespace"],
    },
    "k8s_service": {
        "required": ["namespace", "ports", "selector"],
        "optional": ["service_type", "labels", "annotations", "cluster_ip", "external_ips", "load_balancer_ip"],
        "immutable": ["name", "namespace", "cluster_ip"],
    },
    "k8s_ingress": {
        "required": ["namespace", "rules"],
        "optional": ["labels", "annotations", "tls", "ingress_class"],
        "immutable": ["name", "namespace"],
    },
    "k8s_configmap": {
        "required": ["namespace", "data"],
        "optional": ["labels", "annotations"],
        "immutable": ["name", "namespace"],
    },
    "k8s_secret": {
        "required": ["namespace"],
        "optional": ["secret_type", "data", "string_data", "labels", "annotations"],
        "immutable": ["name", "namespace", "secret_type"],
    },
    "k8s_persistent_volume_claim": {
        "required": ["namespace", "storage_class", "access_modes", "storage"],
        "optional": ["labels", "annotations", "selector"],
        "immutable": ["name", "namespace", "storage_class", "access_modes"],
    },
    "k8s_network_policy": {
        "required": ["namespace", "pod_selector"],
        "optional": ["ingress", "egress", "policy_types"],
        "immutable": ["name", "namespace"],
    },
    "k8s_service_account": {
        "required": ["namespace"],
        "optional": ["labels", "annotations", "automount_service_account_token"],
        "immutable": ["name", "namespace"],
    },
    "k8s_rbac_role": {
        "required": ["namespace", "rules"],
        "optional": ["labels", "annotations"],
        "immutable": ["name", "namespace"],
    },
}
