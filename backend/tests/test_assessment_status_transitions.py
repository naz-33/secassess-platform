import json
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.modules.audit.models import AuditLog
from app.modules.findings.models import Finding, FindingSeverity, FindingStatus
from app.modules.scans.models import Scan, ScanStatus, ScanTool

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _create_target(client: TestClient) -> str:
    res = client.post(
        "/api/v1/targets/",
        json={
            "name": f"Status Transition Target {uuid.uuid4().hex[:6]}",
            "base_url": "http://localhost:3000",
            "description": "Target for assessment status transition tests",
            "scope_items": [
                {
                    "asset": "http://localhost:3000",
                    "in_scope": True,
                    "notes": "Root target",
                }
            ],
        },
    )
    assert res.status_code == 201
    return res.json()["id"]


def _create_assessment(client: TestClient, target_id: str, name: str = "Status Test") -> str:
    res = client.post(
        "/api/v1/assessments/",
        json={"name": name, "target_id": target_id},
    )
    assert res.status_code == 201
    assert res.json()["status"] == "draft"
    return res.json()["id"]


def _trigger_mocked_nmap_scan(client: TestClient, assessment_id: str):
    xml_content = (FIXTURES_DIR / "nmap_open_ports.xml").read_text(encoding="utf-8")
    mock_proc = MagicMock()
    mock_proc.stdout = xml_content
    mock_proc.stderr = ""
    mock_proc.returncode = 0

    with patch("subprocess.run", return_value=mock_proc):
        return client.post(
            f"/api/v1/assessments/{assessment_id}/scans",
            json={
                "tool": "nmap",
                "target": "http://localhost:3000",
                "options": {"top_ports": 50, "timing": "-T3"},
            },
        )


def test_create_assessment_rejects_client_supplied_status(assessor_client: TestClient):
    target_id = _create_target(assessor_client)

    for bad_status in ("in_progress", "running", "completed", "archived", "draft"):
        res = assessor_client.post(
            "/api/v1/assessments/",
            json={
                "name": "Should Reject Status",
                "target_id": target_id,
                "status": bad_status,
            },
        )
        assert res.status_code == 422


def test_recon_scan_auto_transitions_draft_to_in_progress_with_audit(
    assessor_client: TestClient,
):
    target_id = _create_target(assessor_client)
    assessment_id = _create_assessment(assessor_client, target_id, "Recon Auto Transition")

    scan_res = _trigger_mocked_nmap_scan(assessor_client, assessment_id)
    assert scan_res.status_code == 202

    ass_res = assessor_client.get(f"/api/v1/assessments/{assessment_id}")
    assert ass_res.status_code == 200
    assert ass_res.json()["status"] == "in_progress"

    db = SessionLocal()
    try:
        logs = (
            db.query(AuditLog)
            .filter(AuditLog.action == "assessment_status_changed")
            .all()
        )
        matching = [
            json.loads(log.detail)
            for log in logs
            if log.detail and assessment_id in log.detail
        ]
        assert any(
            d["from_status"] == "draft"
            and d["to_status"] == "in_progress"
            and d["automatic"] is True
            for d in matching
        )
    finally:
        db.close()


def test_web_assessment_auto_transitions_draft_to_in_progress_with_audit(
    assessor_client: TestClient,
):
    target_id = _create_target(assessor_client)
    assessment_id = _create_assessment(assessor_client, target_id, "Web Auto Transition")

    with patch("app.modules.web_assessment.service._run_web_assessment_background_worker"):
        res = assessor_client.post(
            f"/api/v1/assessments/{assessment_id}/web-assessment",
            json={"categories": ["security_headers"], "include_zap": False},
        )
    assert res.status_code == 202

    ass_res = assessor_client.get(f"/api/v1/assessments/{assessment_id}")
    assert ass_res.status_code == 200
    assert ass_res.json()["status"] == "in_progress"

    db = SessionLocal()
    try:
        logs = (
            db.query(AuditLog)
            .filter(AuditLog.action == "assessment_status_changed")
            .all()
        )
        matching = [
            json.loads(log.detail)
            for log in logs
            if log.detail and assessment_id in log.detail
        ]
        assert any(
            d["from_status"] == "draft"
            and d["to_status"] == "in_progress"
            and d["automatic"] is True
            for d in matching
        )
    finally:
        db.close()


def test_patch_assessment_status_rbac(
    unauth_client: TestClient,
    viewer_client: TestClient,
    assessor_client: TestClient,
    admin_client: TestClient,
):
    target_id = _create_target(assessor_client)
    assessment_id = _create_assessment(assessor_client, target_id, "RBAC Status Test")
    assert _trigger_mocked_nmap_scan(assessor_client, assessment_id).status_code == 202

    # Unauthenticated -> 401
    res_unauth = unauth_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "completed"},
    )
    assert res_unauth.status_code == 401

    # Viewer -> 403
    res_viewer = viewer_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "completed"},
    )
    assert res_viewer.status_code == 403

    # Assessor -> 200
    res_assessor = assessor_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "completed"},
    )
    assert res_assessor.status_code == 200
    assert res_assessor.json()["status"] == "completed"

    # Admin -> 200 (completed -> in_progress)
    res_admin = admin_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "in_progress"},
    )
    assert res_admin.status_code == 200
    assert res_admin.json()["status"] == "in_progress"


def test_rejected_and_allowed_status_transitions_and_scan_blocking(
    assessor_client: TestClient,
):
    target_id = _create_target(assessor_client)
    assessment_id = _create_assessment(assessor_client, target_id, "Transition Matrix")

    # 1. From draft, all manual PATCH transitions are rejected
    for target_status in ("draft", "in_progress", "running", "completed", "archived"):
        res = assessor_client.patch(
            f"/api/v1/assessments/{assessment_id}",
            json={"status": target_status},
        )
        assert res.status_code == 409, f"Expected 409 for draft -> {target_status}, got {res.status_code}"

    # Move draft -> in_progress via scan
    assert _trigger_mocked_nmap_scan(assessor_client, assessment_id).status_code == 202

    # 2. From in_progress, only completed is allowed
    for bad_status in ("draft", "in_progress", "running", "archived"):
        res = assessor_client.patch(
            f"/api/v1/assessments/{assessment_id}",
            json={"status": bad_status},
        )
        assert res.status_code == 409, f"Expected 409 for in_progress -> {bad_status}, got {res.status_code}"

    # 3. Completion blocked if any scan is pending/running
    db = SessionLocal()
    try:
        pending_scan = Scan(
            assessment_id=uuid.UUID(assessment_id),
            tool=ScanTool.CURL,
            command="curl test",
            status=ScanStatus.RUNNING,
        )
        db.add(pending_scan)
        db.commit()
        pending_scan_id = pending_scan.id
    finally:
        db.close()

    res_active_scan = assessor_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "completed"},
    )
    assert res_active_scan.status_code == 409
    assert "pending or running" in res_active_scan.json()["detail"].lower()

    # Mark scan completed, add an unverified finding -> still blocked
    db = SessionLocal()
    try:
        scan_row = db.get(Scan, pending_scan_id)
        scan_row.status = ScanStatus.COMPLETED
        finding = Finding(
            assessment_id=uuid.UUID(assessment_id),
            scan_id=pending_scan_id,
            title="Test Finding",
            category="security_headers",
            description="Needs triage",
            severity=FindingSeverity.LOW,
            original_severity=FindingSeverity.LOW,
            status=FindingStatus.UNVERIFIED,
        )
        db.add(finding)
        db.commit()
        finding_id = finding.id
    finally:
        db.close()

    res_unverified = assessor_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "completed"},
    )
    assert res_unverified.status_code == 409
    assert "unverified" in res_unverified.json()["detail"].lower()

    # Move finding to needs_testing -> still blocked
    db = SessionLocal()
    try:
        f_row = db.get(Finding, finding_id)
        f_row.status = FindingStatus.NEEDS_TESTING
        db.commit()
    finally:
        db.close()

    res_needs_testing = assessor_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "completed"},
    )
    assert res_needs_testing.status_code == 409
    assert "needs_testing" in res_needs_testing.json()["detail"].lower()

    # Confirm finding -> completion succeeds
    db = SessionLocal()
    try:
        f_row = db.get(Finding, finding_id)
        f_row.status = FindingStatus.CONFIRMED
        db.commit()
    finally:
        db.close()

    res_complete = assessor_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "completed"},
    )
    assert res_complete.status_code == 200
    assert res_complete.json()["status"] == "completed"

    # 4. New scans are rejected on completed assessment
    assert _trigger_mocked_nmap_scan(assessor_client, assessment_id).status_code == 409
    with patch("app.modules.web_assessment.service._run_web_assessment_background_worker"):
        web_res = assessor_client.post(
            f"/api/v1/assessments/{assessment_id}/web-assessment",
            json={"categories": ["security_headers"], "include_zap": False},
        )
    assert web_res.status_code == 409

    # 5. From completed, invalid transitions are rejected
    for bad_status in ("draft", "running", "completed"):
        res = assessor_client.patch(
            f"/api/v1/assessments/{assessment_id}",
            json={"status": bad_status},
        )
        assert res.status_code == 409

    # 6. completed -> in_progress -> completed -> archived
    res_reopen = assessor_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "in_progress"},
    )
    assert res_reopen.status_code == 200
    assert res_reopen.json()["status"] == "in_progress"

    res_recomplete = assessor_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "completed"},
    )
    assert res_recomplete.status_code == 200
    assert res_recomplete.json()["status"] == "completed"

    res_archive = assessor_client.patch(
        f"/api/v1/assessments/{assessment_id}",
        json={"status": "archived"},
    )
    assert res_archive.status_code == 200
    assert res_archive.json()["status"] == "archived"

    # 7. New scans are rejected on archived assessment
    assert _trigger_mocked_nmap_scan(assessor_client, assessment_id).status_code == 409
    with patch("app.modules.web_assessment.service._run_web_assessment_background_worker"):
        web_res_archived = assessor_client.post(
            f"/api/v1/assessments/{assessment_id}/web-assessment",
            json={"categories": ["security_headers"], "include_zap": False},
        )
    assert web_res_archived.status_code == 409

    # 8. From archived, all transitions are rejected
    for target_status in ("draft", "in_progress", "running", "completed", "archived"):
        res = assessor_client.patch(
            f"/api/v1/assessments/{assessment_id}",
            json={"status": target_status},
        )
        assert res.status_code == 409
