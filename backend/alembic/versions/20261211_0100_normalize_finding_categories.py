"""Normalize existing findings.category values to canonical snake_case.

Revision ID: 20261211_normalize_categories
Revises: 20261204_add_scan_tools
Create Date: 2026-12-11
"""
import re
from typing import Optional, Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "20261211_normalize_categories"
down_revision: Union[str, None] = "20261204_add_scan_tools"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _normalize_category(category: Optional[str]) -> str:
    if not category:
        return "other"
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", category.strip())
    s = re.sub(r"[^a-zA-Z0-9]+", "_", s)
    s = re.sub(r"_+", "_", s).strip("_").lower()
    return s or "other"


def upgrade() -> None:
    bind = op.get_bind()
    rows = bind.execute(sa.text("SELECT id, category FROM findings")).fetchall()
    for row in rows:
        normalized = _normalize_category(row.category)
        if row.category != normalized:
            bind.execute(
                sa.text("UPDATE findings SET category = :category WHERE id = :id"),
                {"category": normalized, "id": row.id},
            )


def downgrade() -> None:
    # Irreversible data normalization; no-op to preserve data integrity.
    pass
