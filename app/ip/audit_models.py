"""SQLAlchemy 2.0 审计计数表：仅记录各类脱敏占位符计数，严禁落库原文或 mapping。"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Index, Integer, String, Uuid
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """ORM 声明式基类。"""


class IpRedactionAudit(Base):
    """个人 IP 文本脱敏审计计数表。

    遵循平台统一字段约定：id(UUID)、org_id、site_id、created_at、created_by、updated_at、deleted_at。
    表结构仅含类别整数计数，不设任何原文字段或 mapping 字段。
    """

    __tablename__ = "ip_redaction_audits"
    __table_args__ = (
        Index("ix_ip_redaction_audits_org_site_created", "org_id", "site_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    org_id: Mapped[UUID] = mapped_column(Uuid, nullable=False, index=True)
    site_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_by: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)

    caller_action: Mapped[str] = mapped_column(String(64), nullable=False, default="invoke_llm_safe")
    gateway_status: Mapped[str] = mapped_column(String(32), nullable=False, default="ok")

    phone_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    email_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    idcard_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bankcard_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    uscc_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    addr_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    person_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_redacted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
