"""The command line: python -m cli.main, or infracode once it is installed."""

import argparse
import getpass
import logging
import os
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent.parent))

from core import __version__
from core.engine import InfraEngine, InfraTemplate
from core.security.compliance import ComplianceEngine
from core.security.encryption import AES256GCMEncryption
from core.security.scanner import SEVERITIES, SecurityScanner
from core.security.vault import SecretVault
from core.state import StateManager
from core.versioning.version_control import VersionControl, start_repository

RECORDED = "Nothing was created in a cloud. The result is in the state, and 'infracode state list' shows it."


def user() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return "cli"


def values_of(args) -> dict:
    pairs = [item.partition("=") for item in args.var or []]
    wrong = [name for name, equals, _ in pairs if not equals]
    if wrong:
        raise ValueError(f"write --var {wrong[0]}=value")
    return {name: value for name, _, value in pairs}


def confirmed(question: str, args) -> bool:
    return args.auto_approve or input(f"\n{question} Type yes: ").strip().lower() == "yes"


def cmd_init(args) -> int:
    folder = Path(args.name)
    if folder.exists():
        raise ValueError(f"{args.name} exists already")
    folder.mkdir(parents=True)
    starter = {
        "infracode": {"version": "1.0"},
        "name": folder.name,
        "description": "",
        "provider": "aws",
        "variables": {"environment": {"type": "string", "default": "dev"}},
        "resources": {"main-vpc": {"type": "aws_vpc", "cidr_block": "10.0.0.0/16", "tags": {"Environment": "${var.environment}"}}},
    }
    (folder / "infrastructure.yaml").write_text(yaml.safe_dump(starter, sort_keys=False), encoding="utf-8")
    (folder / ".gitignore").write_text(".infracode/\n.env\n", encoding="utf-8")
    start_repository(args.name, "Start the project")
    print(f"{args.name}/infrastructure.yaml is ready to edit. Then, in that folder:\n\n  infracode plan --config infrastructure.yaml")
    return 0


def cmd_validate(args) -> int:
    engine = InfraEngine()
    template = engine.load_template(args.template, partial=True)
    issues = engine.validate_template(template)
    for issue in issues:
        print(f"{issue['level']:<8} {issue['resource'] or template.name}: {issue['message']}")
    if not issues:
        print(f"{template.name}: {len(template.resources)} resources, well formed. 'scan' and 'compliance' look at its security.")
    return int(any(issue["level"] == "error" for issue in issues))


def checked_plan(engine: InfraEngine, args) -> dict:
    template = engine.load_template(args.config, values_of(args))
    errors = [issue for issue in engine.validate_template(template) if issue["level"] == "error"]
    if errors:
        raise ValueError("the template has mistakes:\n" + "\n".join(f"  {e['resource'] or template.name}: {e['message']}" for e in errors))
    return engine.plan(template)


def cmd_plan(args) -> int:
    print(checked_plan(InfraEngine(StateManager()), args)["plan"].format_text())
    return 0


def carry_out(engine: InfraEngine, state: StateManager, plan: dict, action: str, template: str) -> int:
    history = VersionControl()
    lock = state.acquire_lock(user(), action)
    try:
        touched = [item["resource_id"] for item in plan["actions"] if item["action"] != "no-op"]
        change = history.record_change(action, template, user(), touched, plan["summary"])
        result = engine.apply(plan, auto_approve=True)
        history.update_status(change.change_id, result["status"])
    finally:
        state.release_lock(lock.lock_id)
    for error in result["errors"]:
        print(f"{error['resource_id']}: {error['error']}", file=sys.stderr)
    print(f"\n{len(result['resources'])} recorded, {len(result['errors'])} failed. {RECORDED}")
    return int(result["status"] != "success")


def cmd_apply(args) -> int:
    state = StateManager()
    engine = InfraEngine(state)
    plan = checked_plan(engine, args)
    print(plan["plan"].format_text())
    if len(plan["actions"]) == plan["summary"]["noop"]:
        return 0
    if not confirmed("Record this?", args):
        print("Nothing was changed.")
        return 0
    return carry_out(engine, state, plan, "apply", args.config)


def cmd_destroy(args) -> int:
    state = StateManager()
    engine = InfraEngine(state)
    plan = engine.plan(InfraTemplate("1.0", "everything in the state"))
    print(plan["plan"].format_text())
    if not plan["actions"]:
        return 0
    if not confirmed("Take all of it out of the state?", args):
        print("Nothing was changed.")
        return 0
    return carry_out(engine, state, plan, "destroy", "")


def cmd_scan(args) -> int:
    template = InfraEngine().load_template(args.template, partial=True)
    findings = SecurityScanner().scan_template(template)
    report = SecurityScanner.generate_report(findings)
    counts = ", ".join(f"{report['severity_breakdown'][level]} {level.lower()}" for level in SEVERITIES if report["severity_breakdown"][level])
    print(f"{template.name}: {report['score']} of 100. {counts or 'Nothing found'}")
    for finding in findings:
        print(f"\n{finding.severity.title()}: {finding.title}  ({finding.rule_id}, {finding.resource_id})")
        print(f"  {finding.description}\n  {finding.remediation}\n  {', '.join(finding.framework_refs)}")
    return int(not report["pass"])


def cmd_compliance(args) -> int:
    template = InfraEngine().load_template(args.config, partial=True)
    engine = ComplianceEngine()
    own = [engine.load_custom_policy(args.policy)] if args.policy else []
    chosen = args.frameworks.split(",") if args.frameworks else own or None
    reports = engine.assess(template, chosen)
    for report in reports:
        if report.score is None:
            print(f"{report.name}: none of its {report.total_controls} rules apply to this template")
            continue
        apart = "does not apply" if report.not_applicable == 1 else "do not apply"
        print(f"{report.name}: {report.passing} met, {report.not_applicable} {apart}, {report.failing} not met{':' if report.failing else ''}")
        for v in report.violations:
            print(f"  {v.severity.title()}: {v.control}  ({v.policy_id}, {v.resource_id})\n    {v.remediation}")
    return int(any(report.failing for report in reports))


def cmd_state(args) -> int:
    state = StateManager()
    if args.state_cmd == "versions":
        for version in state.list_versions():
            print(f"{version['serial']:>4}  {version['timestamp'][:16].replace('T', ' ')}  {version['resource_count']} resources")
    elif args.state_cmd == "rollback":
        lock = state.acquire_lock(user(), "rollback")
        try:
            result = state.rollback(args.serial)
            history = VersionControl()
            history.update_status(history.record_change("rollback", f"to version {args.serial}", user()).change_id, "success")
        finally:
            state.release_lock(lock.lock_id)
        print(f"The state is as it was in version {args.serial}, saved as version {result['new_serial']}. This changes the record only.")
    elif args.state_cmd == "export":
        state.export_state(args.output)
        print(f"{args.output} holds the state without encryption. Delete it when you are done.")
    elif args.state_cmd == "unlock":
        print("The lock is gone." if state.force_unlock() else "There was no lock.")
    else:
        resources = state.get_resources()
        width = max(map(len, resources), default=0)
        for name, data in resources.items():
            print(f"{name:<{width}}  {data.get('type')}, {data.get('status')}")
        print(f"\n{len(resources)} resources in version {state.serial}. The file is {'encrypted' if state.encrypted else 'not encrypted: set INFRACODE_ENCRYPTION_KEY'}.")
    return 0


def cmd_history(args) -> int:
    for item in VersionControl().get_history(args.limit):
        print(f"{item['timestamp'][:16].replace('T', ' ')}  {item['action']:<9} {item['status']:<16} {item['author']}  {item['template']}")
    return 0


def cmd_vault(args) -> int:
    vault = SecretVault()
    if args.vault_cmd == "set":
        # asked for, so it stays out of the history of the shell
        value = getpass.getpass(f"Value of {args.key}: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        if not value:
            raise ValueError("the value is empty")
        vault.set_secret(args.key, value, user())
        print(f"{args.key} is in the vault. Refer to it as ${{vault.{args.key}}}")
    elif args.vault_cmd == "get":
        value = vault.get_secret(args.key, user())
        if value is None:
            raise ValueError(f"the vault has no {args.key}")
        print(value)
    elif args.vault_cmd == "delete":
        if not vault.delete_secret(args.key, user()):
            raise ValueError(f"the vault has no {args.key}")
        print(f"{args.key} is gone from the vault.")
    else:
        for item in vault.list_secrets():
            print(f"{item['key']}  version {item['version']}, {item['created_at'][:10]}")
    return 0


def cmd_key(args) -> int:
    print(AES256GCMEncryption.generate_key())
    return 0


def cmd_serve(args) -> int:
    from api.server import run_server
    return run_server(args.port)


def cmd_version(args) -> int:
    print(f"InfraCode {__version__}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="infracode", description="Check, plan and scan a description of infrastructure. Nothing is created in a cloud.")
    commands = parser.add_subparsers(dest="command", metavar="command")

    def add(name, run, text):
        command = commands.add_parser(name, help=text, description=text)
        command.set_defaults(run=run)
        return command

    def with_template(command):
        command.add_argument("--config", "-c", required=True, metavar="FILE", help="the template")
        return command

    def with_answers(command, variables=True):
        if variables:
            command.add_argument("--var", action="append", metavar="NAME=VALUE", help="the value of a variable")
        return command

    add("init", cmd_init, "start a project in a new folder").add_argument("name")
    add("validate", cmd_validate, "look for mistakes in a template").add_argument("template")
    with_answers(with_template(add("plan", cmd_plan, "show what would change in the state")))
    apply = with_answers(with_template(add("apply", cmd_apply, "record the change in the state")))
    destroy = add("destroy", cmd_destroy, "take everything out of the state")
    for command in (apply, destroy):
        command.add_argument("--auto-approve", action="store_true", help="do not ask first")
    add("scan", cmd_scan, "look for security mistakes; ends with 1 when one is high or critical").add_argument("template")
    compliance = with_template(add("compliance", cmd_compliance, "compare a template with rules; ends with 1 when one is not met"))
    compliance.add_argument("--policy", "-p", metavar="FILE", help="rules of your own, used instead of the built in ones")
    compliance.add_argument("--frameworks", "-f", metavar="LIST", help="some of cis_aws, nist_800_53, pci_dss_v4, with commas")

    state = add("state", cmd_state, "read the state or go back to an earlier one").add_subparsers(dest="state_cmd", metavar="action")
    state.add_parser("list", help="the resources")
    state.add_parser("versions", help="the earlier versions")
    state.add_parser("rollback", help="go back to a version").add_argument("serial", type=int)
    state.add_parser("export", help="write a plain copy").add_argument("--output", "-o", default="state-export.json")
    state.add_parser("unlock", help="remove a lock that was left behind")
    add("history", cmd_history, "who applied what, and when").add_argument("--limit", "-n", type=int, default=20)
    vault = add("vault", cmd_vault, "keep secrets out of the template").add_subparsers(dest="vault_cmd", metavar="action")
    vault.add_parser("list", help="the names")
    for name, text in (("set", "ask for a value and keep it"), ("get", "print a value"), ("delete", "forget a value")):
        vault.add_parser(name, help=text).add_argument("key")
    add("key", cmd_key, "print a new encryption key")
    add("serve", cmd_serve, "open the web page on this machine").add_argument("--port", type=int, default=int(os.environ.get("INFRACODE_PORT", "8000")))
    add("version", cmd_version, "print the version")
    return parser


def main() -> int:
    logging.basicConfig(level=os.environ.get("INFRACODE_LOG_LEVEL", "WARNING").upper(), format="%(name)s: %(message)s")
    parser = build_parser()
    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return 0
    try:
        return args.run(args)
    except BrokenPipeError:  # the reader, such as head, had enough
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except (ValueError, OSError, RuntimeError) as error:
        hint = ", for example --var name=value" if str(error).startswith("a value is needed") else ""
        print(f"infracode: {error}{hint}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
