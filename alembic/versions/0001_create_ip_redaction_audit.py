"""创建个人 IP 脱敏纯计数审计表（含统一审计与软删除字段，严禁原文/mapping 列）。

Revision ID: 0001_ip_redaction_audit
Revises:
Create Date: 2026-12-05
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_ip_redaction_audit"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ip_redaction_audits",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("caller_action", sa.String(length=64), nullable=False),
        sa.Column("gateway_status", sa.String(length=32), nullable=False),
        sa.Column("phone_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("email_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("idcard_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("bankcard_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("uscc_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("addr_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("person_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_redacted_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_index("ix_ip_redaction_audits_org_id", "ip_redaction_audits", ["org_id"])
    op.create_index("ix_ip_redaction_audits_site_id", "ip_redaction_audits", ["site_id"])
    op.create_index("ix_ip_redaction_audits_deleted_at", "ip_redaction_audits", ["deleted_at"])
    op.create_index(
        "ix_ip_redaction_audits_org_site_created",
        "ip_redaction_audits",
        ["org_id", "site_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_table("ip_redaction_audits")
