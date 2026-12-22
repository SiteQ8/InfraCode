"""The same work as the command line, over HTTP, and the web page that uses it.

There is no sign in, so it listens on this machine only. Put it behind something that knows who is asking
before you let anybody else reach it.
"""

import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.middleware.trustedhost import TrustedHostMiddleware
    from fastapi.responses import FileResponse, JSONResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import AliasChoices, BaseModel, Field
except ImportError:
    sys.exit('The web page needs two more packages: pip install -e ".[api]"')

from core import __version__
from core.engine import InfraEngine
from core.providers import PROVIDERS
from core.security.compliance import ComplianceEngine
from core.security.scanner import SecurityScanner
from core.state import StateManager
from core.versioning.version_control import VersionControl

app = FastAPI(title="InfraCode", version=__version__, docs_url="/api/docs", redoc_url=None)
# a page on another site cannot reach the API by giving its own name to this address
app.add_middleware(TrustedHostMiddleware, allowed_hosts=os.environ.get("INFRACODE_ALLOWED_HOSTS", "localhost,127.0.0.1").split(","))


@app.middleware("http")
async def own_page_only(request: Request, call_next):
    """A page of another site may not change anything here, even when it is open in the same browser."""
    origin = request.headers.get("origin")
    if request.method != "GET" and origin and urlsplit(origin).netloc != request.headers.get("host"):
        return JSONResponse({"detail": "this request comes from another site"}, status_code=403)
    return await call_next(request)


app.mount("/gui", StaticFiles(directory=ROOT / "gui"), name="gui")


class Template(BaseModel):
    content: str = Field(validation_alias=AliasChoices("content", "template_content"))
    format: str = "yaml"
    variables: dict = {}


class Apply(Template):
    auto_approve: bool = False


@app.exception_handler(ValueError)
@app.exception_handler(RuntimeError)
@app.exception_handler(FileNotFoundError)
async def explain(request: Request, error: Exception):
    return JSONResponse({"detail": str(error)}, status_code=404 if isinstance(error, FileNotFoundError) else 400)


def load(request: Template, partial: bool = True):
    engine = InfraEngine(StateManager())
    given = {name: value for name, value in request.variables.items() if value not in (None, "")}
    return engine, engine.load_string(request.content, request.format, given, partial)


@app.get("/")
def page():
    return FileResponse(ROOT / "gui" / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__}


@app.get("/api/templates")
def templates():
    """The templates that come with InfraCode."""
    found = []
    for path in sorted((ROOT / "templates").glob("*/*.yaml")):
        template = InfraEngine().parser.parse_file(str(path))
        found.append({
            "file": path.relative_to(ROOT / "templates").as_posix(),
            "name": template.name,
            "description": template.description,
            "provider": template.provider,
            "content": path.read_text(encoding="utf-8"),
        })
    return {"templates": found}


@app.get("/api/providers")
def providers():
    return {"providers": {name: {"resource_types": list(schemas), "count": len(schemas)} for name, schemas in PROVIDERS.items()}}


@app.post("/api/validate")
def validate(request: Template):
    engine, template = load(request)
    issues = engine.validate_template(template)
    return {
        "valid": not any(issue["level"] == "error" for issue in issues),
        "issues": issues,
        "resources": len(template.resources),
        "variables": template.variables,
    }


def checked_plan(request: Template):
    engine, template = load(request, partial=False)
    errors = [issue for issue in engine.validate_template(template) if issue["level"] == "error"]
    if errors:
        raise ValueError("; ".join(f"{issue['resource'] or template.name}: {issue['message']}" for issue in errors))
    return engine, template, engine.plan(template)


@app.post("/api/plan")
def plan(request: Template):
    _, _, planned = checked_plan(request)
    return {"plan": planned["plan"].to_dict(), "text": planned["plan"].format_text()}


@app.post("/api/apply")
def apply(request: Apply):
    if not request.auto_approve:
        raise HTTPException(403, "the plan has to be approved: send auto_approve as true")
    engine, template, planned = checked_plan(request)
    history = VersionControl()
    lock = engine.state_manager.acquire_lock("the web page", "apply")
    try:
        touched = [item["resource_id"] for item in planned["actions"] if item["action"] != "no-op"]
        change = history.record_change("apply", template.name, "the web page", touched, planned["summary"])
        results = engine.apply(planned, auto_approve=True)
        history.update_status(change.change_id, results["status"])
    finally:
        engine.state_manager.release_lock(lock.lock_id)
    return {"results": results, "change_id": change.change_id}


@app.post("/api/scan")
def scan(request: Template):
    _, template = load(request)
    return SecurityScanner.generate_report(SecurityScanner().scan_template(template))


@app.post("/api/compliance")
def compliance(request: Template):
    _, template = load(request)
    return {"reports": [report.to_dict() for report in ComplianceEngine().assess(template)]}


@app.get("/api/state")
def state():
    manager = StateManager()
    return {"resources": manager.get_resources(), "resource_count": len(manager.get_resources()), "serial": manager.serial, "encrypted": manager.encrypted}


@app.get("/api/state/versions")
def versions():
    return {"versions": StateManager().list_versions()[::-1]}


@app.post("/api/state/rollback/{serial}")
def rollback(serial: int):
    manager, history = StateManager(), VersionControl()
    lock = manager.acquire_lock("the web page", "rollback")
    try:
        result = manager.rollback(serial)
        change = history.record_change("rollback", f"to version {serial}", "the web page")
        history.update_status(change.change_id, "success")
    finally:
        manager.release_lock(lock.lock_id)
    return result


@app.get("/api/history")
def history(limit: int = 50):
    return {"history": VersionControl().get_history(limit)}


def run_server(port: int = 0) -> int:
    import uvicorn
    port = port or int(os.environ.get("INFRACODE_PORT", "8000"))
    print(f"InfraCode is at http://localhost:{port}  (Ctrl+C stops it)")
    uvicorn.run(app, host=os.environ.get("INFRACODE_HOST", "127.0.0.1"), port=port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(run_server())
