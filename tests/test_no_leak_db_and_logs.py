"""验收标准 3：数据库与日志中检索不到测试用的原始手机号、身份证号（含正常/异常与 PG 16 集成测试）。"""

from __future__ import annotations

import logging
import os
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from app.ip import Base, IpRedactionAudit, invoke_llm_safe
from app.ip.gateway_stub import LowLevelLlmGatewayClient
from tests.test_redaction_cases import make_fake_bankcard, make_fake_idcard

SENSITIVE_PHONE = "13800138999"
SENSITIVE_IDCARD = make_fake_idcard("11010519900808123")
SENSITIVE_BANKCARD = make_fake_bankcard("622202100188889999")
SENSITIVE_EMAIL = "secret.guest@demo-space.cn"


def _sample_prompt() -> str:
    return (
        f"主持人林晓晴转述外部访客张明远的信息：手机 {SENSITIVE_PHONE}，"
        f"身份证 {SENSITIVE_IDCARD}，银行卡 {SENSITIVE_BANKCARD}，邮箱 {SENSITIVE_EMAIL}。"
    )


def _assert_zero_leak_in_logs(caplog: pytest.LogCaptureFixture) -> None:
    full_log = "\n".join(record.getMessage() for record in caplog.records)
    for rec in caplog.records:
        if rec.exc_info and rec.exc_info[1] is not None:
            full_log += "\n" + str(rec.exc_info[1])
    for secret in (SENSITIVE_PHONE, SENSITIVE_IDCARD, SENSITIVE_BANKCARD, SENSITIVE_EMAIL):
        assert secret not in full_log, f"日志泄露敏感原值: {secret}"


def _assert_zero_leak_in_db_rows(rows: list[IpRedactionAudit]) -> None:
    assert len(rows) >= 1
    # 校验表结构本身不包含原文字段或 mapping 字段
    col_names = {c.name for c in IpRedactionAudit.__table__.columns}
    assert not any(bad in col_names for bad in ("raw_text", "masked_text", "mapping", "mapping_json", "prompt"))
    for row in rows:
        serialized = " ".join(str(getattr(row, col)) for col in col_names)
        for secret in (SENSITIVE_PHONE, SENSITIVE_IDCARD, SENSITIVE_BANKCARD, SENSITIVE_EMAIL):
            assert secret not in serialized, f"数据库审计表泄露敏感原值: {secret}"


def test_acceptance_3_no_leak_in_db_and_logs_normal_and_error_paths(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """验收标准 3：正常调用与网关异常路径下，数据库审计表与全级别日志中均检索不到原始手机号、身份证号。"""
    caplog.set_level(logging.DEBUG)
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    org_id = uuid4()
    site_id = uuid4()

    try:
        with Session(engine) as session:
            # 1) 正常调用路径
            gw_ok = LowLevelLlmGatewayClient(prefix="总结：")
            result = invoke_llm_safe(
                _sample_prompt(),
                allowlist=["林晓晴"],
                org_id=org_id,
                site_id=site_id,
                session=session,
                gateway_client=gw_ok,
            )
            session.commit()

            # 模型网关收到的只有脱敏后文本，不含原值
            assert len(gw_ok.received_prompts) == 1
            for secret in (SENSITIVE_PHONE, SENSITIVE_IDCARD, SENSITIVE_BANKCARD, SENSITIVE_EMAIL):
                assert secret not in gw_ok.received_prompts[0]
            # 回填后恢复原值，且 allowlist 主持人保留
            assert result.restored_text == "总结：" + _sample_prompt()
            assert result.audit_id is not None
            assert result.counts["PHONE"] == 1
            assert result.counts["IDCARD"] == 1

            # 2) 网关抛错路径：同样清空 mapping、记录仅计数审计且日志不泄原值
            gw_fail = LowLevelLlmGatewayClient(should_fail=True)
            with pytest.raises(RuntimeError, match="模拟模型网关超时"):
                invoke_llm_safe(
                    _sample_prompt(),
                    allowlist=["林晓晴"],
                    org_id=org_id,
                    site_id=site_id,
                    session=session,
                    gateway_client=gw_fail,
                )
            session.commit()

            rows = list(session.scalars(select(IpRedactionAudit)).all())
            assert len(rows) == 2
            assert {r.gateway_status for r in rows} == {"ok", "error"}
            _assert_zero_leak_in_db_rows(rows)
            _assert_zero_leak_in_logs(caplog)
    finally:
        engine.dispose()


def test_concurrent_invocations_isolate_memory_mappings() -> None:
    """并发多线程调用时各自内存 mapping 完全隔离，互不串改。"""
    prompts = [f"访客手机 13800138{i:03d}，身份证 {make_fake_idcard(f'11010519900101{i:03d}')}" for i in range(100, 112)]

    def _run_one(p: str) -> str:
        res = invoke_llm_safe(p, gateway_client=LowLevelLlmGatewayClient(prefix=""))
        return res.restored_text

    with ThreadPoolExecutor(max_workers=4) as pool:
        outputs = list(pool.map(_run_one, prompts))
    assert outputs == prompts


def test_postgres_16_alembic_and_zero_leak_audit_integration(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """真实 PostgreSQL 16 + Alembic 迁移集成测试：验证迁移版本与全列扫描零敏感原值泄露。"""
    db_url = os.getenv("DATABASE_URL") or os.getenv("TEST_DATABASE_URL")
    if not db_url or not db_url.startswith("postgresql"):
        pytest.skip("未配置 PostgreSQL DATABASE_URL，跳过 PG 16 集成测试")

    caplog.set_level(logging.DEBUG)
    engine = create_engine(db_url)
    try:
        with Session(engine) as session:
            server_num = int(session.execute(text("SHOW server_version_num")).scalar_one())
            assert server_num // 10000 == 16, f"期望 PostgreSQL 16，当前 server_version_num={server_num}"
            alembic_rev = session.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            assert alembic_rev == "0001_ip_redaction_audit"

            session.execute(text("DELETE FROM ip_redaction_audits"))
            session.commit()

            res = invoke_llm_safe(
                _sample_prompt(),
                allowlist=["林晓晴"],
                org_id=uuid4(),
                site_id=uuid4(),
                session=session,
                gateway_client=LowLevelLlmGatewayClient(prefix="PG复核："),
            )
            session.commit()

            assert res.audit_id is not None
            assert res.restored_text == "PG复核：" + _sample_prompt()

            rows = list(session.scalars(select(IpRedactionAudit)).all())
            _assert_zero_leak_in_db_rows(rows)
            _assert_zero_leak_in_logs(caplog)
    finally:
        engine.dispose()
