import uuid
from typing import List, Optional
from sqlalchemy.orm import Session
from app.core.exceptions import NotFoundException, ConflictException
from app.modules.targets import TargetService
from app.modules.audit import AuditService
from app.modules.assessments.models import Assessment, AssessmentStatus
from app.modules.assessments.repository import AssessmentRepository
from app.modules.assessments.schemas import AssessmentCreate, AssessmentRead


ALLOWED_STATUS_TRANSITIONS: dict[AssessmentStatus, set[AssessmentStatus]] = {
    AssessmentStatus.IN_PROGRESS: {AssessmentStatus.COMPLETED},
    AssessmentStatus.COMPLETED: {
        AssessmentStatus.IN_PROGRESS,
        AssessmentStatus.ARCHIVED,
    },
}


class AssessmentService:
    """Public business logic service for security assessment lifecycles."""

    def __init__(self, db: Session):
        self.db = db
        self.repository = AssessmentRepository(db)
        self.target_service = TargetService(db)
        self.audit_service = AuditService(db)

    def create_assessment(
        self,
        assessment_in: AssessmentCreate,
        user_id: Optional[uuid.UUID] = None,
    ) -> AssessmentRead:
        """Create a new security assessment cycle after verifying the target exists."""
        target = self.target_service.get_target(assessment_in.target_id)
        if not target:
            raise NotFoundException("Target", assessment_in.target_id)

        effective_user_id = user_id or assessment_in.created_by

        assessment = Assessment(
            name=assessment_in.name,
            target_id=assessment_in.target_id,
            status=AssessmentStatus.DRAFT,
            created_by=effective_user_id,
        )
        created = self.repository.create(assessment)

        # Audit log creation
        self.audit_service.log_action(
            action="assessment_created",
            detail={
                "assessment_id": str(created.id),
                "name": created.name,
                "target_id": str(created.target_id),
            },
            user_id=effective_user_id,
        )

        return AssessmentRead.model_validate(created)

    def get_assessment(self, assessment_id: uuid.UUID) -> Optional[AssessmentRead]:
        """Fetch assessment by ID."""
        assessment = self.repository.get_by_id(assessment_id)
        if not assessment:
            return None
        return AssessmentRead.model_validate(assessment)

    def lock_assessment(self, assessment_id: uuid.UUID) -> Optional[AssessmentRead]:
        """Acquire a row-level lock on the assessment for the current transaction."""
        assessment = self.repository.get_by_id_for_update(assessment_id)
        if not assessment:
            return None
        return AssessmentRead.model_validate(assessment)

    def list_assessments(self, limit: int = 100, offset: int = 0) -> List[AssessmentRead]:
        """List assessments ordered by creation date."""
        records = self.repository.list_all(limit=limit, offset=offset)
        return [AssessmentRead.model_validate(a) for a in records]

    def start_if_draft(
        self,
        assessment_id: uuid.UUID,
        user_id: Optional[uuid.UUID] = None,
    ) -> AssessmentRead:
        """Automatically transition an assessment from draft to in_progress when a scan starts."""
        assessment = self.repository.get_by_id(assessment_id)
        if not assessment:
            raise NotFoundException("Assessment", assessment_id)

        if assessment.status == AssessmentStatus.DRAFT:
            assessment.status = AssessmentStatus.IN_PROGRESS
            updated = self.repository.update(assessment)
            self.audit_service.log_action(
                action="assessment_status_changed",
                detail={
                    "assessment_id": str(updated.id),
                    "from_status": AssessmentStatus.DRAFT.value,
                    "to_status": AssessmentStatus.IN_PROGRESS.value,
                    "automatic": True,
                },
                user_id=user_id,
            )
            return AssessmentRead.model_validate(updated)

        return AssessmentRead.model_validate(assessment)

    def update_status(
        self,
        assessment_id: uuid.UUID,
        new_status: AssessmentStatus,
        user_id: Optional[uuid.UUID] = None,
    ) -> AssessmentRead:
        """Validate and perform an explicit assessment status transition."""
        assessment = self.repository.get_by_id(assessment_id)
        if not assessment:
            raise NotFoundException("Assessment", assessment_id)

        old_status = assessment.status
        allowed_targets = ALLOWED_STATUS_TRANSITIONS.get(old_status, set())
        if new_status not in allowed_targets:
            raise ConflictException(
                f"Invalid assessment status transition from '{old_status.value}' to '{new_status.value}'."
            )

        if new_status == AssessmentStatus.COMPLETED:
            from app.modules.scans import ScanService, ScanStatus
            from app.modules.findings import FindingService

            scans = ScanService(self.db).list_scans_for_assessment(assessment_id)
            active_scans = [
                s for s in scans if s.status in (ScanStatus.PENDING, ScanStatus.RUNNING)
            ]
            if active_scans:
                raise ConflictException(
                    f"Cannot complete assessment while {len(active_scans)} scan(s) are pending or running."
                )

            findings_summary = FindingService(self.db).get_findings_summary(assessment_id)
            unverified = findings_summary.by_status.get("unverified", 0)
            needs_testing = findings_summary.by_status.get("needs_testing", 0)
            if unverified > 0 or needs_testing > 0:
                reasons = []
                if unverified > 0:
                    reasons.append(f"{unverified} unverified")
                if needs_testing > 0:
                    reasons.append(f"{needs_testing} needs_testing")
                raise ConflictException(
                    f"Cannot complete assessment while findings still require triage ({', '.join(reasons)})."
                )

        assessment.status = new_status
        updated = self.repository.update(assessment)

        self.audit_service.log_action(
            action="assessment_status_changed",
            detail={
                "assessment_id": str(updated.id),
                "from_status": old_status.value,
                "to_status": new_status.value,
                "automatic": False,
            },
            user_id=user_id,
        )
        return AssessmentRead.model_validate(updated)
