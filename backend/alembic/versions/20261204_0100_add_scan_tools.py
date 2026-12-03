"""Expand scans.tool enum to support additional scanning adapters.

Revision ID: 20261204_add_scan_tools
Revises: 20261110_asset_discoveries
Create Date: 2026-12-04
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "20261204_add_scan_tools"
down_revision: Union[str, None] = "20261125_unique_constraints"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TABLE scans DROP CONSTRAINT IF EXISTS scantool")
    op.alter_column(
        "scans",
        "tool",
        existing_type=sa.String(length=4),
        type_=sa.String(length=32),
        existing_nullable=False,
    )
    op.create_check_constraint(
        "scantool",
        "scans",
        "tool IN ('NMAP', 'DNS', 'WHOIS', 'WHATWEB', 'SSLSCAN', 'NIKTO', 'ZAP', 'CURL')",
    )


def downgrade() -> None:
    op.execute("ALTER TABLE scans DROP CONSTRAINT IF EXISTS scantool")
    op.alter_column(
        "scans",
        "tool",
        existing_type=sa.String(length=32),
        type_=sa.String(length=4),
        existing_nullable=False,
    )
    op.create_check_constraint(
        "scantool",
        "scans",
        "tool IN ('NMAP', 'DNS', 'ZAP', 'CURL')",
    )
