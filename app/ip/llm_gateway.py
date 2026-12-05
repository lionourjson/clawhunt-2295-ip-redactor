"""个人 IP 模块唯一合法的模型网关调用入口（脱敏 -> 调网关 -> 仅计数审计 -> 回填 -> 销毁 mapping）。"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy.orm import Session

from .audit_models import IpRedactionAudit
from .config import IpRedactorConfig
from .gateway_stub import LlmGatewayProtocol, LowLevelLlmGatewayClient, call_raw_llm_gateway
from .log_sanitizer import SensitiveDataLogFilter
from .redactor import redact_for_llm_with_counts, restore

logger = logging.getLogger("app.ip.llm_gateway")
if not any(isinstance(f, SensitiveDataLogFilter) for f in logger.filters):
    logger.addFilter(SensitiveDataLogFilter())


@dataclass(frozen=True, slots=True)
class LlmSafeInvokeResult:
    """统一模型入口的安全返回结果（不含 mapping，仅包含回填后文本与审计计数）。"""

    restored_text: str
    masked_prompt: str
    counts: dict[str, int]
    audit_id: UUID | None = None


def _persist_audit_counts(
    session: Session | None,
    *,
    org_id: UUID | None,
    site_id: UUID | None,
    created_by: UUID | None,
    caller_action: str,
    gateway_status: str,
    counts: dict[str, int],
) -> UUID | None:
    if session is None or org_id is None:
        return None
    audit = IpRedactionAudit(
        org_id=org_id,
        site_id=site_id,
        created_by=created_by,
        caller_action=caller_action,
        gateway_status=gateway_status,
        phone_count=counts["PHONE"],
        email_count=counts["EMAIL"],
        idcard_count=counts["IDCARD"],
        bankcard_count=counts["BANKCARD"],
        uscc_count=counts["USCC"],
        addr_count=counts["ADDR"],
        person_count=counts["PERSON"],
        total_redacted_count=sum(counts.values()),
    )
    session.add(audit)
    session.flush()
    return audit.id


def invoke_llm_safe(
    text: str,
    *,
    allowlist: Iterable[str] | None = None,
    org_id: UUID | None = None,
    site_id: UUID | None = None,
    created_by: UUID | None = None,
    session: Session | None = None,
    gateway_client: LlmGatewayProtocol | None = None,
    model: str | None = None,
    caller_action: str = "invoke_llm_safe",
    config: IpRedactorConfig | None = None,
) -> LlmSafeInvokeResult:
    """个人 IP 模块唯一合法的模型调用入口。

    安全不变量：
    1. 发送到模型网关的永远是脱敏后的 `masked_text`，不发送原始敏感实体。
    2. `mapping` 仅作为本函数局部内存变量存活，无论成功或异常，均在 `finally` 中 `clear()` 销毁。
    3. 审计记录与日志仅写入各类占位符整数计数，绝不落库、绝不输出原值或 `mapping`。
    """
    cfg = config if config is not None else IpRedactorConfig.from_env()
    merged_allowlist = list(cfg.default_allowlist)
    if allowlist:
        merged_allowlist.extend(allowlist)

    masked_prompt, mapping, counts = redact_for_llm_with_counts(text, allowlist=merged_allowlist)
    total_count = sum(counts.values())

    try:
        logger.info(
            "ip_llm_invoke_start action=%s total_redacted=%d counts=%s",
            caller_action,
            total_count,
            counts,
        )
        client = gateway_client if gateway_client is not None else LowLevelLlmGatewayClient()
        raw_reply = call_raw_llm_gateway(masked_prompt, client=client, model=model)
        restored = restore(raw_reply, mapping)
        audit_id = _persist_audit_counts(
            session,
            org_id=org_id,
            site_id=site_id,
            created_by=created_by,
            caller_action=caller_action,
            gateway_status="ok",
            counts=counts,
        )
        logger.info(
            "ip_llm_invoke_success action=%s total_redacted=%d audit_id=%s",
            caller_action,
            total_count,
            audit_id,
        )
        return LlmSafeInvokeResult(
            restored_text=restored,
            masked_prompt=masked_prompt,
            counts=dict(counts),
            audit_id=audit_id,
        )
    except Exception:
        _persist_audit_counts(
            session,
            org_id=org_id,
            site_id=site_id,
            created_by=created_by,
            caller_action=caller_action,
            gateway_status="error",
            counts=counts,
        )
        logger.exception(
            "ip_llm_invoke_failed action=%s total_redacted=%d",
            caller_action,
            total_count,
        )
        raise
    finally:
        # 无论成功或异常，均在调用结束时显式清空销毁内存中的 mapping
        mapping.clear()
        del mapping
