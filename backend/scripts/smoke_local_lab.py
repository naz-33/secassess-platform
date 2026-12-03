"""Live Docker Compose local-lab workflow smoke test over real HTTP endpoints.

Exercises the full backend workflow against a running Compose stack
(backend + db + juice-shop + zap):
  health -> login -> target/scope -> assessment -> recon scans -> scope rejection
  -> web assessment (curl + ZAP) -> findings -> evidence upload -> verification
  -> severity override -> dashboard -> report (default opt-out + explicit opt-in)
  -> findings export -> audit log.
"""
import io
import os
import sys
import time
import uuid
import zlib
import struct

import docx
import httpx


API_BASE = os.getenv("SMOKE_API_URL", "http://localhost:8000/api/v1").rstrip("/")
ADMIN_EMAIL = os.getenv("SEED_ADMIN_EMAIL", "admin@secassess.local")
ADMIN_PASSWORD = os.getenv("SEED_ADMIN_PASSWORD", "AdminSecurePassword123!")
ASSESSOR_EMAIL = os.getenv("SEED_ASSESSOR_EMAIL", "assessor@secassess.local")
ASSESSOR_PASSWORD = os.getenv("SEED_ASSESSOR_PASSWORD", "AssessorSecurePassword123!")
LAB_TARGET_URL = os.getenv("SMOKE_TARGET_URL", "http://juice-shop:3000")


def _make_minimal_png() -> bytes:
    """Create a valid 2x2 RGBA PNG without external asset dependencies."""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack("!I", len(data))
            + tag
            + data
            + struct.pack("!I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack("!IIBBBBB", 2, 2, 8, 6, 0, 0, 0)
    raw_scanlines = b"\x00\x20\x80\xc0\xff\x20\x80\xc0\xff" * 2
    idat = zlib.compress(raw_scanlines)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _wait_for_api(client: httpx.Client, timeout_seconds: int = 60) -> None:
    deadline = time.monotonic() + timeout_seconds
    last_err = ""
    while time.monotonic() < deadline:
        try:
            resp = client.get(f"{API_BASE}/health", timeout=5.0)
            if resp.status_code == 200 and resp.json().get("status") == "ok":
                return
            last_err = f"status={resp.status_code} body={resp.text}"
        except httpx.HTTPError as exc:
            last_err = str(exc)
        time.sleep(1.5)
    raise RuntimeError(f"Backend API did not become healthy at {API_BASE}/health: {last_err}")


def _poll_until_done(
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    timeout_seconds: int = 180,
) -> dict:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        resp = client.get(url, headers=headers, timeout=15.0)
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("status") in {"completed", "failed", "rejected"}:
            return payload
        time.sleep(1.5)
    raise TimeoutError(f"Timed out waiting for completion at {url}")


def _docx_text(raw_bytes: bytes) -> str:
    doc = docx.Document(io.BytesIO(raw_bytes))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                parts.append(cell.text)
    return "\n".join(parts)


def run_smoke() -> None:
    with httpx.Client(timeout=30.0) as client:
        print(f"[1/10] Waiting for backend health at {API_BASE}/health ...")
        _wait_for_api(client)

        print("[2/10] Authenticating admin and assessor accounts ...")
        admin_login = client.post(
            f"{API_BASE}/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
        )
        admin_login.raise_for_status()
        admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

        assessor_login = client.post(
            f"{API_BASE}/auth/login",
            json={"email": ASSESSOR_EMAIL, "password": ASSESSOR_PASSWORD},
        )
        assessor_login.raise_for_status()
        assessor_headers = {"Authorization": f"Bearer {assessor_login.json()['access_token']}"}

        print("[3/10] Creating target with explicit scope boundary and assessment ...")
        target_resp = client.post(
            f"{API_BASE}/targets/",
            headers=assessor_headers,
            json={
                "name": f"Compose Smoke Juice Shop {uuid.uuid4().hex[:8]}",
                "base_url": LAB_TARGET_URL,
                "authorization_note": "Authorized local Docker Compose lab smoke test",
                "scope_items": [
                    {"asset": LAB_TARGET_URL, "in_scope": True, "notes": "Approved local lab"},
                    {"asset": f"{LAB_TARGET_URL}/admin", "in_scope": False, "notes": "Deliberate scope fence"},
                ],
            },
        )
        target_resp.raise_for_status()
        target_id = target_resp.json()["id"]

        ass_resp = client.post(
            f"{API_BASE}/assessments/",
            headers=assessor_headers,
            json={"name": f"Compose Smoke Assessment {uuid.uuid4().hex[:8]}", "target_id": target_id},
        )
        ass_resp.raise_for_status()
        assessment_id = ass_resp.json()["id"]

        print("[4/10] Checking available scan tools and running recon scans + scope check ...")
        tools_resp = client.get(f"{API_BASE}/scans/tools", headers=assessor_headers)
        tools_resp.raise_for_status()
        tools_map = {item["tool"]: item for item in tools_resp.json()}
        assert {"nmap", "dns", "whois", "whatweb", "sslscan", "nikto"}.issubset(tools_map.keys())

        nmap_resp = client.post(
            f"{API_BASE}/assessments/{assessment_id}/scans",
            headers=assessor_headers,
            json={
                "tool": "nmap",
                "target": LAB_TARGET_URL,
                "options": {"ports": "3000", "timing": "-T2", "service_version": True},
            },
        )
        assert nmap_resp.status_code == 202, nmap_resp.text
        nmap_done = _poll_until_done(
            client,
            f"{API_BASE}/assessments/{assessment_id}/scans/{nmap_resp.json()['id']}",
            assessor_headers,
        )
        assert nmap_done["status"] == "completed", nmap_done

        if tools_map["whatweb"]["available"]:
            ww_resp = client.post(
                f"{API_BASE}/assessments/{assessment_id}/scans",
                headers=assessor_headers,
                json={
                    "tool": "whatweb",
                    "target": LAB_TARGET_URL,
                    "options": {"aggression": 1, "follow_redirect": "same-site"},
                },
            )
            assert ww_resp.status_code == 202, ww_resp.text
            ww_done = _poll_until_done(
                client,
                f"{API_BASE}/assessments/{assessment_id}/scans/{ww_resp.json()['id']}",
                assessor_headers,
            )
            assert ww_done["status"] == "completed", ww_done

        blocked = client.post(
            f"{API_BASE}/assessments/{assessment_id}/scans",
            headers=assessor_headers,
            json={"tool": "nmap", "target": f"{LAB_TARGET_URL}/admin"},
        )
        assert blocked.status_code == 403, f"Expected 403 scope violation, got {blocked.status_code}"

        print("[5/10] Running bounded web assessment (curl + ZAP passive spidering) ...")
        web_resp = client.post(
            f"{API_BASE}/assessments/{assessment_id}/web-assessment",
            headers=assessor_headers,
            json={
                "categories": ["security_headers", "exposed_files", "information_disclosure", "session_management"],
                "include_zap": True,
                "zap_options": {"spider_max_depth": 1, "spider_duration_mins": 1, "run_active_scan": False},
                "options": {"delay_ms": 0, "max_requests": 40},
            },
        )
        assert web_resp.status_code == 202, web_resp.text
        web_done = _poll_until_done(
            client,
            f"{API_BASE}/assessments/{assessment_id}/scans/{web_resp.json()['id']}",
            assessor_headers,
            timeout_seconds=240,
        )
        assert web_done["status"] == "completed", web_done

        print("[6/10] Verifying findings, uploading screenshot evidence, and overriding severity ...")
        findings_resp = client.get(f"{API_BASE}/assessments/{assessment_id}/findings", headers=assessor_headers)
        findings_resp.raise_for_status()
        findings = findings_resp.json()
        assert len(findings) >= 2, f"Expected >= 2 findings, got {len(findings)}"

        confirmed_f = findings[0]
        fp_f = findings[1]

        up_resp = client.post(
            f"{API_BASE}/findings/{confirmed_f['id']}/evidence/upload",
            headers=assessor_headers,
            files={"file": ("smoke_proof.png", io.BytesIO(_make_minimal_png()), "image/png")},
            data={"label": "Smoke Test Screenshot", "notes": "Live Compose local-lab evidence"},
        )
        assert up_resp.status_code == 201, up_resp.text

        v1_resp = client.post(
            f"{API_BASE}/findings/{confirmed_f['id']}/verify",
            headers=assessor_headers,
            json={
                "decision": "confirmed",
                "evidence_reviewed": True,
                "notes": "Confirmed live against Compose Juice Shop during smoke run.",
            },
        )
        assert v1_resp.status_code == 201, v1_resp.text

        sev_resp = client.patch(
            f"{API_BASE}/findings/{confirmed_f['id']}/severity",
            headers=assessor_headers,
            json={
                "severity": "high",
                "justification": "Severity adjusted during live Compose local-lab smoke verification.",
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            },
        )
        assert sev_resp.status_code == 200, sev_resp.text

        v2_resp = client.post(
            f"{API_BASE}/findings/{fp_f['id']}/verify",
            headers=assessor_headers,
            json={
                "decision": "false_positive",
                "evidence_reviewed": True,
                "notes": "Marked false positive to verify report appendix opt-in behavior.",
            },
        )
        assert v2_resp.status_code == 201, v2_resp.text

        print("[7/10] Checking assessment dashboard aggregations ...")
        dash_resp = client.get(f"{API_BASE}/assessments/{assessment_id}/dashboard", headers=assessor_headers)
        dash_resp.raise_for_status()
        assert dash_resp.json()["findings"]["by_status"]["confirmed"] >= 1

        print("[8/10] Compiling default report (appendix must be excluded by default) ...")
        rep_default = client.post(
            f"{API_BASE}/assessments/{assessment_id}/reports",
            headers=assessor_headers,
            json={"format": "docx"},
        )
        assert rep_default.status_code == 202, rep_default.text
        rep_default_done = _poll_until_done(
            client,
            f"{API_BASE}/reports/{rep_default.json()['id']}",
            assessor_headers,
        )
        assert rep_default_done["status"] == "completed", rep_default_done
        assert rep_default_done["snapshot_json"]["include_unverified_appendix"] is False

        dl_default = client.get(f"{API_BASE}/reports/{rep_default_done['id']}/download", headers=assessor_headers)
        dl_default.raise_for_status()
        default_text = _docx_text(dl_default.content)
        assert confirmed_f["title"] in default_text
        assert "Appendix A: Findings Not Confirmed" not in default_text

        print("[9/10] Compiling opt-in report (include_unverified_appendix=True) ...")
        rep_optin = client.post(
            f"{API_BASE}/assessments/{assessment_id}/reports",
            headers=assessor_headers,
            json={"format": "docx", "include_unverified_appendix": True},
        )
        assert rep_optin.status_code == 202, rep_optin.text
        rep_optin_done = _poll_until_done(
            client,
            f"{API_BASE}/reports/{rep_optin.json()['id']}",
            assessor_headers,
        )
        assert rep_optin_done["status"] == "completed", rep_optin_done
        dl_optin = client.get(f"{API_BASE}/reports/{rep_optin_done['id']}/download", headers=assessor_headers)
        dl_optin.raise_for_status()
        assert "Appendix A: Findings Not Confirmed" in _docx_text(dl_optin.content)

        print("[10/10] Verifying confirmed-only export and admin audit log ...")
        exp_resp = client.get(
            f"{API_BASE}/assessments/{assessment_id}/findings/export?format=json",
            headers=assessor_headers,
        )
        exp_resp.raise_for_status()
        exported_ids = {item["id"] for item in exp_resp.json()}
        assert confirmed_f["id"] in exported_ids
        assert fp_f["id"] not in exported_ids

        audit_resp = client.get(f"{API_BASE}/audit-log?limit=100", headers=admin_headers)
        audit_resp.raise_for_status()
        actions = {entry["action"] for entry in audit_resp.json()}
        assert {
            "scan_rejected",
            "web_assessment_started",
            "evidence_uploaded",
            "verification_recorded",
            "severity_overridden",
            "report_generated",
            "findings_exported",
        }.issubset(actions)

    print("SUCCESS: Full live Compose local-lab backend workflow smoke test passed.")


if __name__ == "__main__":
    try:
        run_smoke()
    except Exception as exc:
        print(f"SMOKE TEST FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
