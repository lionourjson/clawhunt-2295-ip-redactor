"""日志防泄露过滤器：防止任何原始敏感信息意外写入应用日志。"""

from __future__ import annotations

import logging

from .redactor import redact_for_llm


class SensitiveDataLogFilter(logging.Filter):
    """在日志输出前对日志消息与异常摘要执行脱敏清洗，阻断原始手机号、身份证号等落入日志。"""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        masked, mapping = redact_for_llm(rendered)
        mapping.clear()
        record.msg = masked
        record.args = ()
        if record.exc_info and record.exc_info[1] is not None:
            exc_type, exc_val, exc_tb = record.exc_info
            masked_err, err_map = redact_for_llm(str(exc_val))
            err_map.clear()
            try:
                sanitized_exc = exc_type(masked_err)
            except Exception:
                sanitized_exc = RuntimeError(masked_err)
            record.exc_info = (exc_type, sanitized_exc, exc_tb)
            record.exc_text = None
        return True
