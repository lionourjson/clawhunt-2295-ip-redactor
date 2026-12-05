"""个人 IP 模块配置加载（全部从环境变量读取，无硬编码密钥）。"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class IpRedactorConfig:
    """脱敏与统一模型入口运行时配置。"""

    database_url: str | None = None
    llm_gateway_url: str | None = None
    ner_user_dict_path: str | None = None
    default_allowlist: tuple[str, ...] = ()

    @classmethod
    def from_env(cls) -> "IpRedactorConfig":
        raw_allow = os.getenv("IP_ALLOWLIST_DEFAULT", "")
        allow = tuple(item.strip() for item in raw_allow.split(",") if item.strip())
        return cls(
            database_url=os.getenv("DATABASE_URL") or os.getenv("TEST_DATABASE_URL"),
            llm_gateway_url=os.getenv("LLM_GATEWAY_URL"),
            ner_user_dict_path=os.getenv("IP_NER_USER_DICT") or None,
            default_allowlist=allow,
        )
