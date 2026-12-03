"""Public service API for scans and runner coordination."""
import logging
import shutil
import uuid
from typing import List, Optional, Dict, Any
from fastapi import BackgroundTasks
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.modules.scans.repository import ScanRepository
from app.modules.scans.runner import ScanRunner
from app.modules.scans.schemas import ScanCreate, ScanRead, ScanToolInfo

logger = logging.getLogger(__name__)


def _run_scan_background_worker(
    scan_id: uuid.UUID,
    argv: list[str] | list[list[str]],
    user_id: Optional[uuid.UUID] = None,
) -> None:
    """Background worker task executing scan subprocess in an isolated database session."""
    db = SessionLocal()
    try:
        runner = ScanRunner(db)
        runner.execute_scan(scan_id=scan_id, argv=argv, user_id=user_id)
    except Exception as exc:
        logger.exception("Error executing background scan %s: %s", scan_id, exc)
    finally:
        db.close()


class ScanService:
    """Public business logic service and background task entrypoint for scans."""

    def __init__(self, db: Session):
        self.db = db
        self.repository = ScanRepository(db)
        self.runner = ScanRunner(db)

    def trigger_scan(
        self,
        assessment_id: uuid.UUID,
        scan_in: ScanCreate,
        background_tasks: Optional[BackgroundTasks] = None,
        *,
        user_id: uuid.UUID,
    ) -> ScanRead:
        """
        Validate target scope, initialize scan record, and enqueue background execution.

        Raises:
            NotFoundException: If assessment or target does not exist.
            ScopeViolationException (403): If target asset is out of scope.
            ValueError (422): If target or tool options are invalid.
        """
        scan, _, argv = self.runner.validate_and_prepare(
            assessment_id=assessment_id,
            tool=scan_in.tool.value,
            target=scan_in.target,
            options=scan_in.options,
            user_id=user_id,
        )

        if background_tasks is not None:
            background_tasks.add_task(
                _run_scan_background_worker,
                scan.id,
                argv,
                user_id,
            )
        else:
            # Synchronous execution fallback (e.g. tests or direct service calls)
            scan = self.runner.execute_scan(scan_id=scan.id, argv=argv, user_id=user_id)

        return ScanRead.model_validate(scan)

    def get_scan(self, scan_id: uuid.UUID) -> Optional[ScanRead]:
        """Retrieve scan status and raw output."""
        scan = self.repository.get_by_id(scan_id)
        if not scan:
            return None
        return ScanRead.model_validate(scan)

    def list_scans_for_assessment(self, assessment_id: uuid.UUID) -> List[ScanRead]:
        """List all scan tool executions for an assessment."""
        scans = self.repository.list_by_assessment(assessment_id)
        return [ScanRead.model_validate(s) for s in scans]

    def get_scans_summary(self, assessment_id: uuid.UUID) -> Dict[str, Any]:
        """Return scan metrics, counts by tool and status, and recent history."""
        summary = self.repository.get_summary(assessment_id)
        summary["recent_scans"] = [ScanRead.model_validate(s) for s in summary["recent_scans"]]
        return summary

    def list_available_tools(self) -> List[ScanToolInfo]:
        """Return supported ScanRunner tools, allow-listed options, and binary availability."""
        tool_specs = [
            {
                "tool": "nmap",
                "label": "Nmap Port & Service Scanner",
                "category": "recon",
                "description": "TCP port discovery and service version detection within bounded -T0..-T4 profiles.",
                "executable": settings.NMAP_PATH,
                "allowed_options": ["top_ports", "ports", "timing", "service_version"],
            },
            {
                "tool": "dns",
                "label": "DNS Record Resolver",
                "category": "recon",
                "description": "Queries allow-listed DNS records (A, AAAA, MX, NS, TXT, CNAME) or reverse PTR.",
                "executable": settings.DIG_PATH,
                "allowed_options": ["record_types", "record_type"],
            },
            {
                "tool": "whois",
                "label": "WHOIS Registration Lookup",
                "category": "recon",
                "description": "Passive domain and IP network registration, ASN/organization, and nameserver lookup.",
                "executable": settings.WHOIS_PATH,
                "allowed_options": ["verbose"],
            },
            {
                "tool": "whatweb",
                "label": "WhatWeb Technology Fingerprinter",
                "category": "web_recon",
                "description": "Non-destructive web server, framework, and technology stack fingerprinting.",
                "executable": settings.WHATWEB_PATH,
                "allowed_options": ["aggression", "follow_redirect", "max_threads"],
            },
            {
                "tool": "sslscan",
                "label": "SSLScan TLS/Cipher Inspector",
                "category": "tls",
                "description": "Inspects supported SSL/TLS protocols, cipher suites, and X.509 certificate metadata.",
                "executable": settings.SSLSCAN_PATH,
                "allowed_options": ["port", "show_sigs", "no_fallback"],
            },
            {
                "tool": "nikto",
                "label": "Nikto Bounded Web Server Scanner",
                "category": "web_recon",
                "description": "Bounded non-DoS web server misconfiguration and banner checks (-Tuning 123b).",
                "executable": settings.NIKTO_PATH,
                "allowed_options": ["tuning", "max_time", "pause", "no_ssl"],
            },
        ]
        results: List[ScanToolInfo] = []
        for spec in tool_specs:
            exe = spec["executable"]
            is_available = bool(shutil.which(exe))
            if spec["tool"] == "dns" and not is_available:
                is_available = bool(shutil.which("dig") or shutil.which(settings.NSLOOKUP_PATH) or shutil.which("nslookup"))
            results.append(
                ScanToolInfo(
                    tool=spec["tool"],
                    label=spec["label"],
                    category=spec["category"],
                    description=spec["description"],
                    executable=exe,
                    available=is_available,
                    allowed_options=spec["allowed_options"],
                )
            )
        return results
