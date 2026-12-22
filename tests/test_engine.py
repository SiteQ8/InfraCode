"""The parser, the order, the plan, the state, the scan, the rules and the command line."""

import base64
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cli.main import main
from core.engine import DependencyGraph, InfraEngine, Resource, TemplateParser
from core.modules import compute, database, networking, storage
from core.plan import PlanEngine
from core.providers import SCHEMAS, BaseProvider
from core.security.compliance import ComplianceEngine
from core.security.encryption import AES256GCMEncryption
from core.security.scanner import SecurityScanner
from core.security.vault import SecretVault
from core.state import StateManager

TEMPLATES = sorted((ROOT / "templates").glob("*/*.yaml"))
KEY = base64.b64encode(b"k" * 32).decode()
VPC = {"type": "aws_vpc", "cidr_block": "10.0.0.0/16"}


@pytest.fixture(autouse=True)
def empty_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("INFRACODE_ENCRYPTION_KEY", raising=False)


def text_of(resources, **more):
    return json.dumps({"name": "test", "provider": "aws", "resources": resources, **more})


def load(engine, resources, values=None, **more):
    return engine.load_string(text_of(resources, **more), "json", values)


def run(monkeypatch, *words, typed=""):
    monkeypatch.setattr(sys, "argv", ["infracode", *map(str, words)])
    monkeypatch.setattr("builtins.input", lambda question="": typed)
    return main()


# Reading a template

def test_a_simple_template():
    template = TemplateParser().parse_string("name: one\nprovider: aws\nresources:\n  net: {type: aws_vpc, cidr_block: 10.0.0.0/16}\n")
    assert (template.name, template.resources[0].id, template.resources[0].type) == ("one", "net", "aws_vpc")


def test_values_and_defaults():
    more = {"variables": {"env": {"default": "dev"}, "size": {"type": "number", "default": 2}}}
    resources = {"net": {**VPC, "name": "${var.env}-net", "count": "${var.size}", "tags": {"Env": "${var.env}"}}}
    engine = InfraEngine()
    plain, given = load(engine, resources, **more).resources[0], load(engine, resources, {"env": "test", "size": "5"}, **more).resources[0]
    assert (plain.name, plain.tags, plain.config["count"]) == ("dev-net", {"Env": "dev"}, 2)
    assert (given.name, given.tags, given.config["count"]) == ("test-net", {"Env": "test"}, 5)


@pytest.mark.parametrize("variables, values, message", [
    ({"env": {"required": True}}, {}, "needed for env"),
    ({}, {"nope": "1"}, "no variable nope"),
    ({"n": {"type": "number"}}, {"n": "x"}, "not a number"),
    ({"env": {"validation": "[a-z]+"}}, {"env": "9"}, "does not match"),
])
def test_values_that_are_wrong(variables, values, message):
    with pytest.raises(ValueError, match=message):
        load(InfraEngine(), {"net": VPC}, values, variables=variables)


def test_a_sensitive_value_stays_a_reference():
    template = load(InfraEngine(), {"net": {**VPC, "x": "${var.pin}"}}, {"pin": "1234"}, variables={"pin": {"sensitive": True}})
    assert template.resources[0].config["x"] == "${var.pin}"


def test_a_key_given_twice_is_refused():
    with pytest.raises(ValueError, match="'type' appears twice, on line 4"):
        TemplateParser().parse_string("resources:\n  web:\n    type: k8s_service\n    type: ClusterIP\n")


def test_validation_finds_the_mistakes():
    engine = InfraEngine()
    template = load(engine, {
        "a": {"type": "aws_vpc"},
        "b": {"type": "aws_moon"},
        "c": {**VPC, "colour": "red", "cidr_block": "10.0.0.1/16"},
        "d": {**VPC, "tags": {"From": "${gone.id} ${var.gone}"}},
    })
    found = {(issue["resource"], issue["level"]) for issue in engine.validate_template(template)}
    assert found == {("a", "error"), ("b", "error"), ("c", "error"), ("c", "warning"), ("d", "error")}


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda path: path.stem)
def test_the_templates_are_well_formed(path):
    engine = InfraEngine()
    assert engine.validate_template(engine.load_template(str(path), partial=True)) == []


# The order

def test_the_order_follows_depends_on_and_references():
    template = load(InfraEngine(), {"db": {"type": "x", "net": "${sub.id}"}, "sub": {"type": "x", "depends_on": ["net"]}, "net": VPC})
    graph = DependencyGraph()
    for resource in template.resources:
        graph.add_resource(resource)
    assert graph.topological_sort() == [["net"], ["sub"], ["db"]]


def test_a_circle_is_found():
    graph = DependencyGraph()
    graph.add_resource(Resource("a", "x", "", "a", dependencies=["b"]))
    graph.add_resource(Resource("b", "x", "", "b", dependencies=["a"]))
    with pytest.raises(ValueError, match="Circular dependency"):
        graph.topological_sort()


# The plan and the state

def test_create_then_update_then_replace_then_delete():
    engine = InfraEngine(StateManager())
    first = {"net": VPC, "sub": {"type": "aws_subnet", "vpc_id": "${net.vpc_id}", "cidr_block": "10.0.1.0/24", "availability_zone": "a"}}
    engine.apply(engine.plan(load(engine, first)), auto_approve=True)
    assert engine.plan(load(engine, first))["summary"]["noop"] == 2

    tagged = {**first, "net": {**VPC, "tags": {"Owner": "me"}}}
    assert engine.plan(load(engine, tagged))["summary"]["update"] == 1
    moved = engine.plan(load(engine, {**first, "net": {**VPC, "cidr_block": "10.9.0.0/16"}}))
    assert moved["summary"]["replace"] == 1 and "cidr_block: 10.0.0.0/16 -> 10.9.0.0/16" in moved["plan"].format_text()

    gone = engine.plan(load(engine, {}))
    assert [action["resource_id"] for action in gone["actions"]] == ["sub", "net"]  # the subnet before its network
    engine.apply(gone, auto_approve=True)
    assert StateManager().get_resources() == {}


def test_nothing_happens_without_approval():
    engine = InfraEngine(StateManager())
    with pytest.raises(PermissionError):
        engine.apply(engine.plan(load(engine, {"net": VPC})))


def test_a_provider_is_called_and_a_failure_stops_only_what_needs_it():
    calls = []

    class Fake(BaseProvider):
        def create(self, resource_id, resource_type, config):
            calls.append(resource_id)
            if resource_id == "net":
                raise RuntimeError("no room")
            return {"outputs": {"id": resource_id}}

        def update(self, resource_id, resource_type, config):
            raise AssertionError

        def delete(self, resource_id, resource_type):
            raise AssertionError

    engine = InfraEngine(StateManager(), {"aws": Fake()})
    template = load(engine, {"net": VPC, "sub": {"type": "aws_subnet", "vpc_id": "${net.id}"}, "bucket": {"type": "aws_s3_bucket", "bucket": "abc"}})
    result = engine.apply(engine.plan(template), auto_approve=True)
    assert result["status"] == "partial_failure" and calls == ["bucket", "net"]
    assert {error["resource_id"] for error in result["errors"]} == {"net", "sub"}
    assert StateManager().get_resource("bucket")["status"] == "active"


def test_a_plan_with_the_same_fingerprint_is_empty():
    resource = Resource("net", "aws_vpc", "aws", "net", {"cidr_block": "10.0.0.0/16"})
    plan = PlanEngine().generate_plan([resource], {"net": {"type": "aws_vpc", "config": {}, "fingerprint": resource.fingerprint}})
    assert plan.summary["noop"] == 1 and "Nothing to change" in plan.format_text()


def test_the_state_with_a_key_and_without():
    state = StateManager("plain")
    state.set_resource("net", {"type": "aws_vpc", "config": {"secret-place": 1}})
    state.save()
    assert "secret-place" in Path("plain/infracode.state").read_text()
    assert oct(os.stat("plain/infracode.state").st_mode)[-3:] == "600"

    state = StateManager("sealed", encryption_key="a passphrase")
    state.set_resource("net", {"type": "aws_vpc", "config": {"secret-place": 1}})
    state.save()
    assert "secret-place" not in "".join(path.read_text() for path in Path("sealed").rglob("*") if path.is_file())
    assert StateManager("sealed", encryption_key="a passphrase").get_resource("net")
    with pytest.raises(ValueError, match="key is wrong"):
        StateManager("sealed", encryption_key="another")
    with pytest.raises(ValueError, match="INFRACODE_ENCRYPTION_KEY"):
        StateManager("sealed")


def test_a_state_of_the_first_version_is_read():
    Path("old").mkdir()
    Path("old/infracode.state").write_text(base64.b64encode(json.dumps({"serial": 4, "resources": {"net": {}}}).encode()).decode())
    state = StateManager("old")
    assert (state.serial, list(state.get_resources())) == (4, ["net"])


def test_a_state_that_was_changed_by_hand_is_refused():
    state = StateManager()
    state.set_resource("net", {"type": "aws_vpc"})
    state.save()
    file = Path(".infracode/state/infracode.state")
    file.write_text(file.read_text().replace("aws_vpc", "aws_xyz"))
    with pytest.raises(ValueError, match="checksum"):
        StateManager()


def test_going_back_to_an_earlier_version():
    state = StateManager()
    for name in ("one", "two"):
        state.set_resource(name, {"type": "x"})
        state.save()
    assert state.rollback(1) == {"rolled_back_to": 1, "new_serial": 3}
    assert list(StateManager().get_resources()) == ["one"]
    with pytest.raises(FileNotFoundError):
        state.rollback(9)


def test_the_lock():
    state = StateManager()
    lock = state.acquire_lock("me", "apply")
    with pytest.raises(RuntimeError, match="me is changing the state"):
        StateManager().acquire_lock("you")
    with pytest.raises(RuntimeError, match="somebody else"):
        state.release_lock("other")
    state.release_lock(lock.lock_id)
    state.acquire_lock("me", timeout=-1)
    StateManager().acquire_lock("you")  # the first one has expired


# Encryption and the vault

@pytest.mark.parametrize("key", [KEY, "6b" * 32, "a passphrase"])
def test_encryption(key):
    sealed = AES256GCMEncryption(key).encrypt("hello", aad="here")
    assert AES256GCMEncryption(key).decrypt(sealed, aad="here") == "hello"
    for wrong, place in ((AES256GCMEncryption("other"), "here"), (AES256GCMEncryption(key), "there")):
        with pytest.raises(ValueError):
            wrong.decrypt(sealed, aad=place)


def test_the_vault():
    with pytest.raises(ValueError, match="INFRACODE_ENCRYPTION_KEY"):
        SecretVault()
    vault = SecretVault(encryption_key=KEY)
    vault.set_secret("db", "one")
    vault.set_secret("db", "two")
    again = SecretVault(encryption_key=KEY)
    assert again.get_secret("db") == "two" and again.list_secrets()[0]["version"] == 2
    assert all(oct(path.stat().st_mode)[-3:] == "600" for path in Path(".infracode/vault").iterdir())
    assert "two" not in Path(".infracode/vault/secrets.vault").read_text() + Path(".infracode/vault/access.log").read_text()
    with pytest.raises(ValueError):
        SecretVault(encryption_key=AES256GCMEncryption.generate_key())
    assert again.delete_secret("db") and not again.delete_secret("db")


# The scan

def rules(kind, **config):
    return {finding.rule_id for finding in SecurityScanner().scan_config("it", kind, config)}


BLOCK = {"block_public_acls": True, "block_public_policy": True, "ignore_public_acls": True, "restrict_public_buckets": True}
WEB = {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}


@pytest.mark.parametrize("kind, bad, good, rule", [
    ("aws_s3_bucket", {"acl": "public-read"}, {"acl": "private", "public_access_block": BLOCK}, "SEC001"),
    ("aws_s3_bucket", {}, {"encryption": {"sse_algorithm": "aws:kms"}}, "SEC002"),
    ("aws_security_group", {"ingress": [{"from_port": 0, "to_port": 65535, "cidr_blocks": ["10.0.0.0/8", "0.0.0.0/0"]}]}, {"ingress": [WEB]}, "SEC003"),
    ("aws_security_group", {"ingress": [{"protocol": "-1", "from_port": 0, "to_port": 0, "ipv6_cidr_blocks": ["::/0"]}]}, {"ingress": [WEB]}, "SEC003"),
    ("aws_security_group", {"ingress": [{**WEB, "from_port": 20, "to_port": 30}]}, {"ingress": [{**WEB, "from_port": 22, "to_port": 22, "cidr_blocks": ["10.1.0.0/16"]}]}, "SEC004"),
    ("azure_nsg", {"rules": [{"destination_port_range": "3389", "source_address_prefix": "*", "access": "Allow", "direction": "Inbound"}]},
     {"rules": [{"destination_port_range": "3389", "source_address_prefix": "*", "access": "Deny", "direction": "Inbound"}]}, "SEC004"),
    ("gcp_firewall_rule", {"allowed": [{"protocol": "tcp", "ports": ["22"]}], "source_ranges": ["0.0.0.0/0"]},
     {"allowed": [{"protocol": "tcp", "ports": ["22"]}], "source_ranges": ["35.235.240.0/20"]}, "SEC004"),
    ("aws_rds_instance", {}, {"storage_encrypted": True}, "SEC005"),
    ("aws_rds_instance", {"publicly_accessible": True}, {"publicly_accessible": False}, "SEC006"),
    ("aws_rds_instance", {}, {"multi_az": True}, "SEC007"),
    ("aws_eks_cluster", {}, {"endpoint_public_access": False}, "SEC008"),
    ("k8s_deployment", {"containers": [{"security_context": {"run_as_non_root": True}}, {"name": "b"}]}, {"containers": [{"security_context": {"run_as_user": 1000}}]}, "SEC009"),
    ("k8s_namespace", {}, None, "SEC010"),
    ("azure_storage_account", {"https_only": False}, {"https_only": True}, "SEC011"),
    ("aws_rds_instance", {"master_password": "Summer2026"}, {"master_password": "${vault.db}"}, "SEC012"),
    ("aws_lambda_function", {"environment": {"X": "AKIA" + "A" * 16}}, {"environment": {"X": "a" * 40}}, "SEC012"),
])
def test_each_rule_sees_the_mistake_and_not_the_right_way(kind, bad, good, rule):
    assert rule in rules(kind, **bad)
    if good is not None:
        assert rule not in rules(kind, **good)


def test_a_namespace_with_a_policy_is_fine():
    template = load(InfraEngine(), {"ns": {"type": "k8s_namespace", "name": "shop"}, "p": {"type": "k8s_network_policy", "namespace": "shop", "pod_selector": {}}})
    assert SecurityScanner().scan_template(template) == []


def test_the_weak_example_and_the_others():
    for path in TEMPLATES:
        report = SecurityScanner.generate_report(SecurityScanner().scan_template(InfraEngine().load_template(str(path), partial=True)))
        assert report["pass"] is (path.stem != "weak"), path
        assert (report["score"], report["total_findings"]) == ((0, 7) if path.stem == "weak" else (100, 0)), path


# The rules of the frameworks

def test_compliance_and_a_policy_of_your_own():
    engine = ComplianceEngine()
    own = engine.load_custom_policy(str(ROOT / "policies" / "cis_benchmarks.yaml"))
    weak = InfraEngine().load_template(str(ROOT / "templates" / "aws" / "weak.yaml"))
    reports = {report.framework: report for report in engine.assess(weak)}
    assert (reports["cis_aws"].failing, reports["pci_dss_v4"].failing, reports[own].failing) == (4, 3, 5)
    assert reports["pci_dss_v4"].not_applicable == 1
    assert engine.assess(load(InfraEngine(), {"net": VPC}), ["cis_aws"])[0].score is None
    with pytest.raises(ValueError, match="no framework is called soc"):
        engine.assess(weak, ["soc"])


def test_a_condition_looks_at_every_item_of_a_list():
    engine = ComplianceEngine()
    own = engine.load_custom_policy(str(ROOT / "policies" / "cis_benchmarks.yaml"))
    good = {"security_context": {"run_as_non_root": True}}
    for containers, failing in (([good, good], 0), ([good, {"name": "b"}], 1), ([], 1)):
        template = load(InfraEngine(), {"app": {"type": "k8s_deployment", "containers": containers}})
        assert engine.assess(template, [own])[0].failing == failing


# What the modules return

def test_the_modules_make_good_resources():
    engine = InfraEngine()
    template = load(engine, {
        **networking.vpc_with_subnets("shop", "10.4.0.0/16"),
        **networking.security_group_web("shop", "${shop-vpc.vpc_id}"),
        **networking.security_group_database("shop", "${shop-vpc.vpc_id}", "${shop-web-sg.sg_id}"),
        **compute.web_servers("shop", "ami-1", ["${shop-private-1.id}", "${shop-private-2.id}"]),
        **compute.kubernetes_deployment("api", "api:1"),
        **database.rds_postgres("shop"),
        **database.aurora_cluster("orders"),
        **storage.secure_s3_bucket("shop-files"),
        **storage.azure_storage_hardened("shopfiles", "shop-rg"),
    })
    assert engine.validate_template(template) == []
    assert SecurityScanner().scan_template(template) == []


# The command line

def test_the_command_line(monkeypatch, capsys):
    vpc, weak = ROOT / "templates/aws/vpc.yaml", ROOT / "templates/aws/weak.yaml"
    assert run(monkeypatch, "init", "shop") == 0
    assert run(monkeypatch, "plan", "-c", "shop/infrastructure.yaml") == 0
    assert run(monkeypatch, "apply", "-c", vpc, typed="no") == 0 and StateManager().get_resources() == {}
    assert run(monkeypatch, "apply", "-c", vpc, typed="yes") == 0 and len(StateManager().get_resources()) == 6
    assert run(monkeypatch, "state", "list") == 0 and "6 resources in version 1" in capsys.readouterr().out
    assert run(monkeypatch, "destroy", "--auto-approve") == 0 and StateManager().get_resources() == {}
    assert run(monkeypatch, "state", "rollback", "1") == 0 and len(StateManager().get_resources()) == 6
    capsys.readouterr()
    assert run(monkeypatch, "history") == 0 and [line.split()[2] for line in capsys.readouterr().out.splitlines()] == ["rollback", "destroy", "apply"]
    assert (run(monkeypatch, "scan", vpc), run(monkeypatch, "scan", weak)) == (0, 1)
    assert (run(monkeypatch, "compliance", "-c", vpc), run(monkeypatch, "compliance", "-c", weak, "-p", ROOT / "policies/cis_benchmarks.yaml")) == (0, 1)
    assert run(monkeypatch, "validate", "none.yaml") == 2 and "there is no file" in capsys.readouterr().err


def test_the_readme_is_right():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"{len(SCHEMAS)} types" in readme
    for rule in SecurityScanner().rules:
        assert f"| {rule.id} | {rule.title} | {rule.severity.title()} | {', '.join(rule.refs)} |" in readme, rule.id
