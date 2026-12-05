"""个人 IP 文本送模型前的脱敏占位替换与无损结果回填核心引擎（S5-IP-012）。"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date

from .ner_local import LocalChinesePersonNER

ENTITY_TYPES: tuple[str, ...] = (
    "PHONE",
    "EMAIL",
    "IDCARD",
    "BANKCARD",
    "USCC",
    "ADDR",
    "PERSON",
)

# 实体冲突消解优先级（数字越小优先级越高）
_TYPE_PRIORITY: dict[str, int] = {
    "IDCARD": 1,
    "USCC": 2,
    "BANKCARD": 3,
    "EMAIL": 4,
    "PHONE": 5,
    "ADDR": 6,
    "PERSON": 7,
}

# 1. 身份证号（18 位，含 GB 11643-1999 校验位与生日合法性校验）
_IDCARD_RE = re.compile(r"(?<![0-9A-Za-z])([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?![0-9A-Za-z])")
_IDCARD_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_IDCARD_CHECKSUM = "10X98765432"

# 2. 统一社会信用代码（18 位，含 GB 32100-2015 校验位校验）
_USCC_RE = re.compile(r"(?<![0-9A-Za-z])([159Y][1239][0-9]{6}[0-9A-HJ-NPQRTUWXY]{10})(?![0-9A-Za-z])")
_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_CHAR_MAP = {ch: idx for idx, ch in enumerate(_USCC_CHARS)}
_USCC_WEIGHTS = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)

# 3. 银行卡号（16–19 位，支持 4 位空格或短横线分隔，严格 Luhn 校验 + 常见卡 BIN 前缀）
_BANKCARD_RE = re.compile(r"(?<!\d)(?:\d{4}[-\s]?){3}\d{4,7}(?!\d)")

# 4. 邮箱
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![A-Za-z0-9._%+-])")

# 5. 手机号与座机
_MOBILE_RE = re.compile(r"(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d(?:[-\s]?\d{4}){2}(?!\d)")
_LANDLINE_RE = re.compile(
    r"(?<!\d)(?:\(?0(?:10|2\d|[3-9]\d{2})\)?[-\s]\d{7,8}(?:-\d{1,4})?|0(?:10|2\d|[3-9]\d{2})\d{7,8})(?!\d)"
)

# 6. 详细门牌地址（必须包含具体路/街/大道/道/巷/弄等 + 明确门牌号，严禁向前吞掉动词或介词）
_ADMIN_CHAR = r"[^\s，。；：、！？（）()《》“”\"'在到于为是的点处所馆棚库厅寄往从将把被给向与和或录访备物样门牌]"
_ADDR_RE = re.compile(
    rf"(?:{_ADMIN_CHAR}{{2,5}}(?:省|自治区))?"
    rf"(?:{_ADMIN_CHAR}{{2,4}}(?:市|自治州))?"
    rf"(?:{_ADMIN_CHAR}{{2,6}}(?:区|县|旗))?"
    rf"(?:{_ADMIN_CHAR}{{2,8}}(?:街道|镇|乡|高新区|开发区|科技园南区|科技园北区|科技园|软件园))?"
    rf"{_ADMIN_CHAR}{{1,10}}(?:大道|大街|路|街|道|巷|弄|胡同|里|村)"
    r"(?:(?:东|南|西|北|中)段)?"
    r"(?:[东南西北]?[0-9一二三四五六七八九十百千]+(?:弄|巷|支弄))?"
    r"[0-9A-Za-z\-]+号(?:院|附[0-9]+号?)?"
    r"(?:[\u4e00-\u9fff0-9A-Za-z]{0,10}(?:大厦|广场|中心|花园|公寓|小区|座|栋|幢|号楼|楼|单元|层|室|号)){0,4}"
)

_EXISTING_TOKEN_RE = re.compile(r"\[(PHONE|EMAIL|IDCARD|BANKCARD|USCC|ADDR|PERSON)_(\d+)\]")


def is_valid_idcard(raw: str) -> bool:
    """校验 18 位中国公民身份号码（出生日期合法 + GB 11643-1999 校验位）。"""
    s = raw.upper()
    if len(s) != 18 or not s[:17].isdigit():
        return False
    try:
        year, month, day = int(s[6:10]), int(s[10:12]), int(s[12:14])
        date(year, month, day)
    except ValueError:
        return False
    total = sum(int(ch) * w for ch, w in zip(s[:17], _IDCARD_WEIGHTS))
    return _IDCARD_CHECKSUM[total % 11] == s[17]


def is_valid_uscc(raw: str) -> bool:
    """校验 18 位统一社会信用代码（GB 32100-2015 校验码）。"""
    s = raw.upper()
    if len(s) != 18:
        return False
    try:
        total = sum(_USCC_CHAR_MAP[ch] * w for ch, w in zip(s[:17], _USCC_WEIGHTS))
    except KeyError:
        return False
    check_idx = (31 - (total % 31)) % 31
    if check_idx >= len(_USCC_CHARS):
        return False
    return _USCC_CHARS[check_idx] == s[17]


def is_valid_bankcard(raw: str) -> bool:
    """校验 16–19 位银行卡号（Luhn 校验 + 银行卡 BIN 前缀，排除订单号与纯重复数字）。"""
    digits = re.sub(r"[-\s]", "", raw)
    if not (16 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    # 常见银行卡号前缀（银联 62、Visa 4、Mastercard 5/2、运通/JCB 3、其他专卡 9）
    if not digits.startswith(("62", "4", "5", "3", "9")):
        return False
    # 若前面不是 4 位分组而是纯连写 18 位且恰好是合法身份证，由更高优先级 IDCARD 先接管
    checksum = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        checksum += n
    return checksum % 10 == 0


@dataclass(frozen=True, slots=True)
class DetectedEntity:
    """识别到的单个敏感实体区间。"""

    start: int
    end: int
    entity_type: str
    value: str


_DEFAULT_NER = LocalChinesePersonNER()


def _detect_structured_entities(text: str) -> list[DetectedEntity]:
    entities: list[DetectedEntity] = []

    for m in _IDCARD_RE.finditer(text):
        val = m.group(1)
        if is_valid_idcard(val):
            entities.append(DetectedEntity(m.start(1), m.end(1), "IDCARD", val))

    for m in _USCC_RE.finditer(text):
        val = m.group(1)
        if is_valid_uscc(val):
            entities.append(DetectedEntity(m.start(1), m.end(1), "USCC", val))

    for m in _BANKCARD_RE.finditer(text):
        val = m.group(0)
        if is_valid_bankcard(val):
            entities.append(DetectedEntity(m.start(0), m.end(0), "BANKCARD", val))

    for m in _EMAIL_RE.finditer(text):
        val = m.group(1)
        entities.append(DetectedEntity(m.start(1), m.end(1), "EMAIL", val))

    for m in _MOBILE_RE.finditer(text):
        val = m.group(0)
        entities.append(DetectedEntity(m.start(0), m.end(0), "PHONE", val))

    for m in _LANDLINE_RE.finditer(text):
        val = m.group(0)
        entities.append(DetectedEntity(m.start(0), m.end(0), "PHONE", val))

    for m in _ADDR_RE.finditer(text):
        val = m.group(0)
        # 至少 6 字且包含「号」以过滤短碎片
        if len(val) >= 6 and "号" in val:
            entities.append(DetectedEntity(m.start(0), m.end(0), "ADDR", val))

    return entities


def _resolve_overlaps(entities: list[DetectedEntity]) -> list[DetectedEntity]:
    """按实体优先级与长度降序选择互不重叠的最优实体集合。"""
    ranked = sorted(
        entities,
        key=lambda e: (_TYPE_PRIORITY[e.entity_type], -(e.end - e.start), e.start),
    )
    selected: list[DetectedEntity] = []
    for cand in ranked:
        if any(not (cand.end <= ex.start or cand.start >= ex.end) for ex in selected):
            continue
        selected.append(cand)
    selected.sort(key=lambda e: e.start)
    return selected


def _collect_existing_indices(text: str) -> dict[str, set[int]]:
    """扫描原文已有的形似占位符编号，分配新编号时避让，保证 100% 无损往返。"""
    used: dict[str, set[int]] = {etype: set() for etype in ENTITY_TYPES}
    for m in _EXISTING_TOKEN_RE.finditer(text):
        used[m.group(1)].add(int(m.group(2)))
    return used


def redact_for_llm_with_counts(
    text: str,
    allowlist: Iterable[str] | None = None,
    *,
    ner: LocalChinesePersonNER | None = None,
) -> tuple[str, dict[str, str], dict[str, int]]:
    """脱敏并返回 (masked_text, mapping, counts)。

    - mapping 格式为 `{placeholder: original_value}`，仅在内存中存活。
    - counts 记录本次替换中各类占位符出现的次数（不含任何原值）。
    """
    counts = {etype: 0 for etype in ENTITY_TYPES}
    if not text:
        return text, {}, counts

    allow_set = {item.strip() for item in (allowlist or ()) if item and item.strip()}

    # 1) 结构化 6 类实体检测与重叠消解
    structured = _resolve_overlaps(_detect_structured_entities(text))
    occupied = [(e.start, e.end) for e in structured]

    # 2) 本地离线 NER 检测第三方人名（避开已占用的结构化区间与 allowlist）
    ner_engine = ner if ner is not None else _DEFAULT_NER
    person_spans = ner_engine.detect_persons(text, allowlist=allow_set, excluded_ranges=occupied)
    all_entities = list(structured)
    for sp in person_spans:
        all_entities.append(DetectedEntity(sp.start, sp.end, "PERSON", sp.text))

    final_entities = _resolve_overlaps(all_entities)

    # 过滤掉精确命中 allowlist 的实体
    final_entities = [e for e in final_entities if e.value not in allow_set]

    used_indices = _collect_existing_indices(text)
    next_index: dict[str, int] = {etype: 1 for etype in ENTITY_TYPES}
    value_to_token: dict[tuple[str, str], str] = {}
    mapping: dict[str, str] = {}

    parts: list[str] = []
    last_pos = 0
    for ent in final_entities:
        parts.append(text[last_pos : ent.start])
        key = (ent.entity_type, ent.value)
        token = value_to_token.get(key)
        if token is None:
            idx = next_index[ent.entity_type]
            while idx in used_indices[ent.entity_type]:
                idx += 1
            used_indices[ent.entity_type].add(idx)
            next_index[ent.entity_type] = idx + 1
            token = f"[{ent.entity_type}_{idx}]"
            value_to_token[key] = token
            mapping[token] = ent.value
        parts.append(token)
        counts[ent.entity_type] += 1
        last_pos = ent.end

    parts.append(text[last_pos:])
    return "".join(parts), mapping, counts


def redact_for_llm(
    text: str,
    allowlist: Iterable[str] | None = None,
    *,
    ner: LocalChinesePersonNER | None = None,
) -> tuple[str, dict[str, str]]:
    """将文本中的 7 类敏感信息替换为标准占位符，返回 `(masked_text, mapping)`。"""
    masked_text, mapping, _ = redact_for_llm_with_counts(text, allowlist=allowlist, ner=ner)
    return masked_text, mapping


def restore(text: str, mapping: Mapping[str, str]) -> str:
    """使用单遍正则按 mapping 精准回填原文，避免二次替换串改。"""
    if not text or not mapping:
        return text
    ordered_keys = sorted(mapping.keys(), key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(k) for k in ordered_keys))
    return pattern.sub(lambda m: mapping[m.group(0)], text)
