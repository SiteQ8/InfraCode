"""The same through the API. Needs the packages of the web page, and httpx."""

import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from api.server import app

VPC = (ROOT / "templates/aws/vpc.yaml").read_text(encoding="utf-8")


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return TestClient(app, base_url="http://localhost")


def test_another_name_for_this_machine_is_refused(client):
    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/api/health", headers={"host": "evil.example"}).status_code == 400


def test_another_site_cannot_change_the_state(client):
    assert client.post("/api/state/rollback/1", headers={"origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/state/rollback/1", headers={"origin": "http://localhost"}).status_code == 404


def test_the_page_and_its_templates(client):
    assert "<title>InfraCode</title>" in client.get("/").text
    assert client.get("/gui/mark.svg").status_code == 200
    assert "aws/weak.yaml" in [item["file"] for item in client.get("/api/templates").json()["templates"]]


def test_plan_apply_and_back(client):
    body = {"content": VPC, "variables": {"environment": "test", "region": ""}}
    assert client.post("/api/plan", json=body).json()["plan"]["summary"]["create"] == 6
    assert client.post("/api/apply", json=body).status_code == 403
    assert client.post("/api/apply", json={**body, "auto_approve": True}).json()["results"]["status"] == "success"
    assert client.get("/api/state").json()["resource_count"] == 6
    assert client.post("/api/apply", json={"template_content": "name: none\nresources: {}\n", "auto_approve": True}).status_code == 200
    assert client.get("/api/state").json()["resource_count"] == 0
    assert client.post("/api/state/rollback/1").json()["new_serial"] == 3
    assert client.post("/api/state/rollback/9").status_code == 404
    assert [item["action"] for item in client.get("/api/history").json()["history"]] == ["rollback", "apply", "apply"]


def test_mistakes_are_explained(client):
    detail = client.post("/api/scan", json={"content": "name: x\nresources:\n  a: [1"}).json()["detail"]
    assert detail.startswith("the template cannot be read at line 3, column 8: ") and "\n" not in detail
    detail = client.post("/api/scan", json={"content": '{"name": 1 2}', "format": "json"}).json()["detail"]
    assert detail.startswith("the template cannot be read at line 1, column 12: ")
    answer = client.post("/api/validate", json={"content": "resources:\n  a: {type: aws_vpc}\n"}).json()
    assert answer["valid"] is False and answer["issues"][0]["message"] == "'cidr_block' is missing"


def test_scan_and_compliance(client):
    body = {"content": (ROOT / "templates/aws/weak.yaml").read_text(encoding="utf-8")}
    assert client.post("/api/scan", json=body).json()["total_findings"] == 7
    assert [report["failing"] for report in client.post("/api/compliance", json=body).json()["reports"]] == [4, 4, 3]
