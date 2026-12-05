# 会员空间平台 · IP 文本送模型前的脱敏占位与结果回填（S5-IP-012）

本仓库交付个人 IP 内容助手模块的敏感信息脱敏占位与无损回填引擎（`redact_for_llm` / `restore`）、唯一合法的模型网关调用入口（`invoke_llm_safe`）、仅计数审计表（SQLAlchemy 2 + Alembic PostgreSQL 16）、日志防泄露过滤器以及 AST 静态防绕过检查脚本。

## 验收标准逐条对照表

| 序号 | 验收标准原文 | 实现文件 | 对应测试用例 / 脚本 | 结果 |
| --- | --- | --- | --- | --- |
| 1 | 40 条虚构文本用例（每类至少 5 条）脱敏召回率 100%、误伤不超过 2 条（pytest 报告） | `app/ip/redactor.py`、`app/ip/ner_local.py` | `tests/test_redaction_cases.py::test_acceptance_1_48_fictional_cases_100_percent_recall_and_low_false_positives`（48 条用例，49/49 召回率 100.00%，误伤 1 条） | 通过 |
| 2 | redact 后再 restore 得到与原文完全一致的文本（属性测试 200 例） | `app/ip/redactor.py` | `tests/test_roundtrip_hypothesis.py::test_acceptance_2_roundtrip_property_200_examples` | 通过 |
| 3 | 数据库与日志中检索不到测试用的原始手机号、身份证号（有测试） | `app/ip/llm_gateway.py`、`app/ip/audit_models.py`、`app/ip/log_sanitizer.py` | `tests/test_no_leak_db_and_logs.py`（正常/异常/并发/PG 16 全列与全级别日志零泄露校验） | 通过 |
| 4 | 静态检查脚本确认模块内只有统一入口调用模型网关 | `scripts/check_llm_entry.py`、`app/ip/llm_gateway.py` | `python scripts/check_llm_entry.py app/ip` 及 `tests/test_static_entry_check.py` | 通过 |

## 本单范围与交付物

- `app/ip/redactor.py`：核心 `redact_for_llm(text, allowlist) -> (masked_text, mapping)` 与 `restore(text, mapping)`，覆盖 7 类敏感实体：
  - 手机号与座机 → `[PHONE_n]`
  - 邮箱 → `[EMAIL_n]`
  - 身份证号（GB 11643-1999 生日与校验位校验）→ `[IDCARD_n]`
  - 银行卡号（Luhn 校验与 BIN 前缀）→ `[BANKCARD_n]`
  - 统一社会信用代码（GB 32100-2015 校验码校验）→ `[USCC_n]`
  - 详细门牌地址（含路/街/大道/巷/弄与明确门牌号）→ `[ADDR_n]`
  - 主持人与已授权嘉宾以外的第三方人名（本地离线 NER）→ `[PERSON_n]`
  - 同值在单次调用内映射到同一占位符；自动避让原文已有形似标记；`restore` 采用单遍正则精确回填。
- `app/ip/ner_local.py`：基于本地离线 `jieba.posseg` 词性标注 + 姓氏与语境校验的中文人名识别器，零外网调用、零境外 SDK。
- `app/ip/llm_gateway.py` & `app/ip/gateway_stub.py`：模块唯一模型调用入口 `invoke_llm_safe`，原子执行「脱敏 → 调底层网关 → 写纯计数审计 → 回填 → `finally` 显式清空销毁内存 `mapping`」。
- `app/ip/audit_models.py` & `alembic/versions/0001_create_ip_redaction_audit.py`：审计计数表 `ip_redaction_audits`，含统一字段 `id(UUID)`、`org_id`、`site_id`、`created_at`、`created_by`、`updated_at`、`deleted_at`（软删除），仅记录 7 类整数计数，无原文与 `mapping` 列。
- `app/ip/log_sanitizer.py`：`SensitiveDataLogFilter`，阻断原始敏感数据进入日志与异常堆栈。
- `scripts/check_llm_entry.py`：AST 静态检查脚本，拦截除 `llm_gateway.py` 以外对底层网关的直导、别名导入、局部导入与动态导入。
- `tests/`：4 个测试模块共 9 项 pytest 用例（8 项离线单测 + 1 项 PostgreSQL 16 + Alembic 集成测试）。

## 生产对接点与环境变量

- `DATABASE_URL`：PostgreSQL 16 数据库连接串（用于 `alembic upgrade head` 与审计计数落库）。
- `LLM_GATEWAY_URL`：私有化模型网关地址；生产集成时实现 `app/ip/gateway_stub.py` 中的 `LlmGatewayProtocol` 并传入 `invoke_llm_safe(..., gateway_client=...)`。
- `IP_NER_USER_DICT`：可选本地离线自定义词典路径。
- `IP_ALLOWLIST_DEFAULT`：逗号分隔的默认豁免名单（主持人与已授权嘉宾显示名），亦可在每次调用时通过 `allowlist` 参数动态传入。

## 运行与测试

### 1. 静态检查与单元测试（零外部依赖）

```bash
pip install -r requirements.txt
python scripts/check_llm_entry.py app/ip
python -m pytest -v -s --tb=short
```

### 2. PostgreSQL 16 + Alembic 迁移集成测试

设置环境变量 `DATABASE_URL` 指向空的 PostgreSQL 16 测试库后运行：

```bash
python -m alembic upgrade head
python -m pytest -v -s --tb=short
```
