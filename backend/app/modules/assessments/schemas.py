import uuid
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict
from app.modules.assessments.models import AssessmentStatus


class AssessmentCreate(BaseModel):
    name: str
    target_id: uuid.UUID
    created_by: Optional[uuid.UUID] = None

    model_config = ConfigDict(extra="forbid")


class AssessmentUpdate(BaseModel):
    status: AssessmentStatus

    model_config = ConfigDict(extra="forbid")


class AssessmentRead(BaseModel):
    id: uuid.UUID
    name: str
    target_id: uuid.UUID
    status: AssessmentStatus
    created_by: Optional[uuid.UUID] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
