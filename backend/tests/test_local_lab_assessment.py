"""Opt-in end-to-end checks for the local Compose security lab."""
import io
import os
import time
import uuid
from unittest.mock import patch

import docx
import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.core.database import SessionLocal
from app.core.exceptions import ScopeViolationException
from app.modules.assessments import AssessmentCreate, AssessmentService
from app.modules.findings import FindingCategory
from app.modules.recon import ReconService
from app.modules.scans import ScanRunner
from app.modules.targets import TargetService
from app.modules.targets.schemas import ScopeItemCreate, TargetCreate
from app.modules.web_assessment.runners.zap_runner import ZapRunner


pytestmark = pytest.mark.skipif(
    os.getenv("RUN_LOCAL_LAB_TESTS") != "1",
    reason="Set RUN_LOCAL_LAB_TESTS=1 to run against the local Juice Shop and ZAP services.",
)


def _wait_for_local_lab(db, target_id: uuid.UUID) -> None:
    deadline = time.monotonic() + 60
    last_error = "services are not ready"
    while time.monotonic() < deadline:
        try:
            response = httpx.get("http://juice-shop:3000/", timeout=5)
            response.raise_for_status()
            ZapRunner(db=db, target_id=target_id).check_reachability()
            return
        except (httpx.HTTPError, ConnectionError) as exc:
            last_error = str(exc)
            time.sleep(1)
    pytest.fail(f"Local Juice Shop/ZAP services were not ready: {last_error}")


def test_local_lab_scanner_and_web_assessment_workflows(client: TestClient, admin_user):
    db = SessionLocal()
    try:
        target = TargetService(db).create_target(
            TargetCreate(
                name=f"Local Juice Shop {uuid.uuid4().hex[:8]}",
                base_url="http://juice-shop:3000",
                scope_items=[
                    ScopeItemCreate(
                        asset="http://juice-shop:3000/admin",
                        in_scope=False,
                        notes="Deliberate local scope boundary",
                    )
                ],
            ), user_id=admin_user.id
        )
        assessment = AssessmentService(db).create_assessment(
            AssessmentCreate(
                name=f"Local Lab Assessment {uuid.uuid4().hex[:8]}",
                target_id=target.id,
            )
        )
        _wait_for_local_lab(db, target.id)

        runner = ScanRunner(db)
        first_nmap = runner.run(
            assessment_id=assessment.id,
            tool="nmap",
            target=target.base_url,
            options={"ports": "3000", "timing": "-T2", "service_version": True},
        )
        second_nmap = runner.run(
            assessment_id=assessment.id,
            tool="nmap",
            target=target.base_url,
            options={"ports": "3000", "timing": "-T2", "service_version": True},
        )
        dns_scan = runner.run(
            assessment_id=assessment.id,
            tool="dns",
            target=target.base_url,
        )

        assert first_nmap.status.value == second_nmap.status.value == "completed"
        assert dns_scan.status.value == "completed"
        recon = ReconService(db)
        first_assets = recon.list_assets(assessment.id, scan_id=first_nmap.id)
        second_assets = recon.list_assets(assessment.id, scan_id=second_nmap.id)
        assets = recon.list_assets(assessment.id)
        assert first_assets and second_assets
        assert len(assets) == len(first_assets) == len(second_assets)
        assert all(
            first_nmap.id in asset.scan_ids and second_nmap.id in asset.scan_ids
            for asset in assets
        )
        assert any(
            asset.type.value == "service"
            and asset.details.get("port") == 3000
            and asset.details.get("name") == "http"
            for asset in first_assets
        )
        assert recon.list_assets(assessment.id, scan_id=dns_scan.id)

        with patch("subprocess.run") as process:
            with pytest.raises(ScopeViolationException):
                runner.run(
                    assessment_id=assessment.id,
                    tool="nmap",
                    target="http://juice-shop:3000/admin",
                )
            process.assert_not_called()

        response = client.post(
            f"/api/v1/assessments/{assessment.id}/web-assessment",
            json={
                "categories": ["exposed_files", "session_management"],
                "include_zap": True,
                "zap_options": {
                    "spider_max_depth": 1,
                    "spider_duration_mins": 1,
                    "run_active_scan": False,
                },
                "options": {"delay_ms": 250, "max_requests": 40},
            },
        )
        assert response.status_code == 202
        scan_id = response.json()["id"]

        detail = client.get(
            f"/api/v1/assessments/{assessment.id}/scans/{scan_id}"
        )
        assert detail.status_code == 200
        assert detail.json()["status"] == "completed"
        assert "ZAP Alerts JSON" in detail.json()["raw_output"]

        findings_response = client.get(
            f"/api/v1/assessments/{assessment.id}/findings"
        )
        assert findings_response.status_code == 200
        findings = findings_response.json()
        exposed = [
            finding
            for finding in findings
            if finding["category"] == FindingCategory.EXPOSED_FILES.value
        ]
        ftp_listing_findings = [
            finding
            for finding in exposed
            if "Directory Listing Enabled" in finding["title"]
        ]
        assert ftp_listing_findings
        assert all(
            finding["affected_url"].endswith("/ftp")
            for finding in ftp_listing_findings
        )

        session_findings = [
            finding
            for finding in findings
            if finding["category"] == FindingCategory.SESSION_MANAGEMENT.value
        ]
        for finding in session_findings:
            finding_detail = client.get(
                f"/api/v1/assessments/{assessment.id}/findings/{finding['id']}"
            )
            assert finding_detail.status_code == 200
            evidence = finding_detail.json()["evidences"]
            assert evidence
            assert all(
                item["content"].startswith("Set-Cookie:")
                for item in evidence
            )
    finally:
        db.close()


def _valid_png_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), color=(30, 120, 180)).save(buf, format="PNG")
    return buf.getvalue()


def _docx_all_text(raw_bytes: bytes) -> str:
    doc = docx.Document(io.BytesIO(raw_bytes))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                parts.append(cell.text)
    return "\n".join(parts)


def test_full_local_lab_end_to_end_workflow(
    admin_client: TestClient,
    unauth_client: TestClient,
):
    """
    Full local-lab backend workflow smoke test over HTTP API endpoints:
    Health -> Auth -> Target/Scope -> Assessment -> Recon Scans (Nmap/WhatWeb/Scope 403)
    -> Web Assessment (curl + ZAP) -> Findings & Evidence Upload -> Assessor Verification
    & Severity Override -> Dashboard -> Report Generation (Opt-In Appendix Verified)
    -> Findings Export -> Audit Trail.
    """
    # 1. Health & Auth
    health = unauth_client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    assessor_email = f"lab_assessor_{uuid.uuid4().hex[:8]}@secassess.local"
    assessor_password = "LabAssessorPassword123!"
    create_user = admin_client.post(
        "/api/v1/users",
        json={
            "name": "Local Lab Assessor",
            "email": assessor_email,
            "password": assessor_password,
            "role": "assessor",
        },
    )
    assert create_user.status_code == 201

    login_res = unauth_client.post(
        "/api/v1/auth/login",
        json={"email": assessor_email, "password": assessor_password},
    )
    assert login_res.status_code == 200
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    me_res = unauth_client.get("/api/v1/auth/me", headers=headers)
    assert me_res.status_code == 200
    assert me_res.json()["email"] == assessor_email

    # 2. Target with explicit in-scope & out-of-scope rules + Assessment
    target_res = unauth_client.post(
        "/api/v1/targets/",
        headers=headers,
        json={
            "name": f"Full Lab Juice Shop {uuid.uuid4().hex[:8]}",
            "base_url": "http://juice-shop:3000",
            "authorization_note": "Instructor-approved local Juice Shop container",
            "scope_items": [
                {"asset": "http://juice-shop:3000", "in_scope": True, "notes": "Approved local lab"},
                {"asset": "http://juice-shop:3000/admin", "in_scope": False, "notes": "Restricted path"},
            ],
        },
    )
    assert target_res.status_code == 201
    target_id = target_res.json()["id"]

    db = SessionLocal()
    try:
        _wait_for_local_lab(db, uuid.UUID(target_id))
    finally:
        db.close()

    ass_res = unauth_client.post(
        "/api/v1/assessments/",
        headers=headers,
        json={"name": f"Full Lab Workflow {uuid.uuid4().hex[:8]}", "target_id": target_id},
    )
    assert ass_res.status_code == 201
    assessment_id = ass_res.json()["id"]

    # 3. Recon tools discovery + Nmap + WhatWeb (if available) + Scope Violation check
    tools_res = unauth_client.get("/api/v1/scans/tools", headers=headers)
    assert tools_res.status_code == 200
    tools_map = {item["tool"]: item for item in tools_res.json()}
    assert {"nmap", "dns", "whatweb", "sslscan"}.issubset(tools_map.keys())
    assert "whois" not in tools_map
    assert "nikto" not in tools_map

    nmap_res = unauth_client.post(
        f"/api/v1/assessments/{assessment_id}/scans",
        headers=headers,
        json={
            "tool": "nmap",
            "target": "http://juice-shop:3000",
            "options": {"ports": "3000", "timing": "-T2", "service_version": True},
        },
    )
    assert nmap_res.status_code == 202
    nmap_detail = unauth_client.get(
        f"/api/v1/assessments/{assessment_id}/scans/{nmap_res.json()['id']}",
        headers=headers,
    )
    assert nmap_detail.status_code == 200
    assert nmap_detail.json()["status"] == "completed"

    if tools_map["whatweb"]["available"]:
        ww_res = unauth_client.post(
            f"/api/v1/assessments/{assessment_id}/scans",
            headers=headers,
            json={
                "tool": "whatweb",
                "target": "http://juice-shop:3000",
                "options": {"aggression": 1, "follow_redirect": "same-site"},
            },
        )
        assert ww_res.status_code == 202
        ww_detail = unauth_client.get(
            f"/api/v1/assessments/{assessment_id}/scans/{ww_res.json()['id']}",
            headers=headers,
        )
        assert ww_detail.status_code == 200
        assert ww_detail.json()["status"] == "completed"

    with patch("subprocess.run") as mock_proc:
        blocked = unauth_client.post(
            f"/api/v1/assessments/{assessment_id}/scans",
            headers=headers,
            json={"tool": "nmap", "target": "http://juice-shop:3000/admin"},
        )
        assert blocked.status_code == 403
        mock_proc.assert_not_called()

    assets_res = unauth_client.get(f"/api/v1/assessments/{assessment_id}/assets", headers=headers)
    assert assets_res.status_code == 200
    assert len(assets_res.json()) > 0

    # 4. Web Assessment (curl + ZAP passive spidering)
    web_res = unauth_client.post(
        f"/api/v1/assessments/{assessment_id}/web-assessment",
        headers=headers,
        json={
            "categories": ["security_headers", "exposed_files", "information_disclosure", "session_management"],
            "include_zap": True,
            "zap_options": {
                "spider_max_depth": 1,
                "spider_duration_mins": 1,
                "run_active_scan": False,
            },
            "options": {"delay_ms": 0, "max_requests": 40},
        },
    )
    assert web_res.status_code == 202
    web_detail = unauth_client.get(
        f"/api/v1/assessments/{assessment_id}/scans/{web_res.json()['id']}",
        headers=headers,
    )
    assert web_detail.status_code == 200
    assert web_detail.json()["status"] == "completed"

    # 5. Findings, Evidence Upload, Assessor Verification & Severity Override
    findings_res = unauth_client.get(f"/api/v1/assessments/{assessment_id}/findings", headers=headers)
    assert findings_res.status_code == 200
    findings = findings_res.json()
    assert len(findings) >= 2

    confirmed_finding = findings[0]
    fp_finding = findings[1]

    upload_res = unauth_client.post(
        f"/api/v1/findings/{confirmed_finding['id']}/evidence/upload",
        headers=headers,
        files={"file": ("local_lab_proof.png", io.BytesIO(_valid_png_bytes()), "image/png")},
        data={"label": "Local Lab Proof Screenshot", "notes": "Verified on Juice Shop"},
    )
    assert upload_res.status_code == 201

    verify_conf = unauth_client.post(
        f"/api/v1/findings/{confirmed_finding['id']}/verify",
        headers=headers,
        json={
            "decision": "confirmed",
            "evidence_reviewed": True,
            "notes": "Confirmed against local Juice Shop container during smoke test.",
        },
    )
    assert verify_conf.status_code == 201

    sev_override = unauth_client.patch(
        f"/api/v1/findings/{confirmed_finding['id']}/severity",
        headers=headers,
        json={
            "severity": "high",
            "justification": "Elevated severity for local-lab end-to-end verification test.",
            "cvss_score": 7.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        },
    )
    assert sev_override.status_code == 200
    assert sev_override.json()["effective_severity"] == "high"

    verify_fp = unauth_client.post(
        f"/api/v1/findings/{fp_finding['id']}/verify",
        headers=headers,
        json={
            "decision": "false_positive",
            "evidence_reviewed": True,
            "notes": "Marked false positive to verify opt-in appendix filtering.",
        },
    )
    assert verify_fp.status_code == 201

    # 6. Dashboard & Summary
    dash_res = unauth_client.get(f"/api/v1/assessments/{assessment_id}/dashboard", headers=headers)
    assert dash_res.status_code == 200
    dash_data = dash_res.json()
    assert dash_data["findings"]["by_status"]["confirmed"] >= 1
    assert any(item["id"] == confirmed_finding["id"] for item in dash_data["top_findings"])

    # 7. Report Generation: Default Opt-Out vs Explicit Opt-In
    default_rep_res = unauth_client.post(
        f"/api/v1/assessments/{assessment_id}/reports",
        headers=headers,
        json={"format": "docx"},
    )
    assert default_rep_res.status_code == 202
    default_rep_id = default_rep_res.json()["id"]
    default_meta = unauth_client.get(f"/api/v1/reports/{default_rep_id}", headers=headers).json()
    assert default_meta["status"] == "completed"
    assert default_meta["snapshot_json"]["include_unverified_appendix"] is False

    default_dl = unauth_client.get(f"/api/v1/reports/{default_rep_id}/download", headers=headers)
    assert default_dl.status_code == 200
    default_text = _docx_all_text(default_dl.content)
    assert confirmed_finding["title"] in default_text
    assert "Appendix A: Findings Not Confirmed" not in default_text

    opt_in_rep_res = unauth_client.post(
        f"/api/v1/assessments/{assessment_id}/reports",
        headers=headers,
        json={"format": "docx", "include_unverified_appendix": True},
    )
    assert opt_in_rep_res.status_code == 202
    opt_in_rep_id = opt_in_rep_res.json()["id"]
    opt_in_dl = unauth_client.get(f"/api/v1/reports/{opt_in_rep_id}/download", headers=headers)
    assert opt_in_dl.status_code == 200
    opt_in_text = _docx_all_text(opt_in_dl.content)
    assert "Appendix A: Findings Not Confirmed" in opt_in_text

    # 8. Findings Export & Audit Log
    export_json = unauth_client.get(
        f"/api/v1/assessments/{assessment_id}/findings/export?format=json",
        headers=headers,
    )
    assert export_json.status_code == 200
    exported_ids = {item["id"] for item in export_json.json()}
    assert confirmed_finding["id"] in exported_ids
    assert fp_finding["id"] not in exported_ids

    export_csv = unauth_client.get(
        f"/api/v1/assessments/{assessment_id}/findings/export?format=csv",
        headers=headers,
    )
    assert export_csv.status_code == 200
    assert "text/csv" in export_csv.headers["content-type"]

    audit_res = admin_client.get("/api/v1/audit-log?limit=100")
    assert audit_res.status_code == 200
    actions = {entry["action"] for entry in audit_res.json()}
    assert {
        "scan_rejected",
        "web_assessment_started",
        "evidence_uploaded",
        "verification_recorded",
        "severity_overridden",
        "report_generated",
        "findings_exported",
    }.issubset(actions)
