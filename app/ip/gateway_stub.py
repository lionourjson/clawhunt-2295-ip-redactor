"""底层模型网关客户端协议与本地桩（仅允许统一入口 app/ip/llm_gateway.py 导入调用）。"""

from __future__ import annotations

from typing import Protocol


class LlmGatewayProtocol(Protocol):
    """底层模型网关发送契约（生产环境按 LLM_GATEWAY_URL 接入私有化模型网关）。"""

    def complete(self, masked_prompt: str, *, model: str | None = None) -> str:
        """发送脱敏后的文本并返回模型生成结果（结果中保留占位符）。"""
        ...


class LowLevelLlmGatewayClient:
    """本地模型网关桩实现：仅接收已脱敏文本并原样或按模板回显，用于离线单测与联调。"""

    def __init__(self, *, prefix: str = "摘要：", should_fail: bool = False) -> None:
        self.prefix = prefix
        self.should_fail = should_fail
        self.received_prompts: list[str] = []

    def complete(self, masked_prompt: str, *, model: str | None = None) -> str:
        self.received_prompts.append(masked_prompt)
        if self.should_fail:
            raise RuntimeError("模拟模型网关超时，请稍后重试")
        return f"{self.prefix}{masked_prompt}"


def call_raw_llm_gateway(
    masked_prompt: str,
    *,
    client: LlmGatewayProtocol | None = None,
    model: str | None = None,
) -> str:
    """底层模型网关调用原语：模块内其他代码禁止绕过 invoke_llm_safe 直接调用。"""
    gw = client if client is not None else LowLevelLlmGatewayClient()
    return gw.complete(masked_prompt, model=model)
