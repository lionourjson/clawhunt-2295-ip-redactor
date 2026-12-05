"""验收标准 2：redact 后再 restore 得到与原文完全一致的文本（属性测试 200 例）。"""

from __future__ import annotations

import random

from app.ip.redactor import redact_for_llm, restore
from tests.test_redaction_cases import make_fake_bankcard, make_fake_idcard, make_fake_uscc

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    HAS_HYPOTHESIS = True
except ImportError:  # pragma: no cover - 无外部 hypothesis 依赖时使用内置 200 例属性测试引擎
    HAS_HYPOTHESIS = False


_FAKE_PHONES = [
    "13800138001",
    "13911223344",
    "+86 186-0001-2233",
    "021-58881234",
    "(010) 65559876",
]
_FAKE_EMAILS = [
    "alpha@example.com",
    "beta.ops+1@sample-space.cn",
    "gamma_02@mock-org.io",
]
_FAKE_IDCARDS = [
    make_fake_idcard("11010519900101123"),
    make_fake_idcard("31011519880512456"),
    make_fake_idcard("44030419921023789"),
]
_FAKE_BANKCARDS = [
    make_fake_bankcard("622202100112345678"),
    make_fake_bankcard("622848001234567890"),
]
_FAKE_USCCS = [
    make_fake_uscc("91310000MA1FL8UX1"),
    make_fake_uscc("91110108MA01G2K93"),
]
_FAKE_ADDRS = [
    "上海市浦东新区世纪大道1088号3栋1205室",
    "北京市朝阳区建国路89号院2号楼801室",
    "杭州市西湖区文三路478号A座1602室",
]
_FAKE_PERSONS = ["张明远", "王建国", "刘志强", "李海涛", "赵文博"]
_ALLOW_PERSONS = ["林晓晴", "顾承泽", "苏婉清"]
_LITERALS = ["[PHONE_1]", "[EMAIL_1]", "[IDCARD_1]", "[PERSON_1]", "[ADDR_2]", r"\1", "$0", "(测试)"]
_FRAGMENTS = [
    "主持人",
    "授权嘉宾",
    "提到",
    "联系方式：",
    "，",
    "。",
    "\n",
    "  ",
    "；复核结果=",
    "【会议纪要】",
    "订单ORD-20261205",
]


def _generate_random_document(rng: random.Random) -> tuple[str, list[str]]:
    pool = (
        _FAKE_PHONES
        + _FAKE_EMAILS
        + _FAKE_IDCARDS
        + _FAKE_BANKCARDS
        + _FAKE_USCCS
        + _FAKE_ADDRS
        + _FAKE_PERSONS
        + _ALLOW_PERSONS
        + _LITERALS
        + _FRAGMENTS
    )
    segment_count = rng.randint(0, 18)
    chosen = [rng.choice(pool) for _ in range(segment_count)]
    # 故意复制某一段验证同值复用
    if chosen and rng.random() < 0.6:
        chosen.append(rng.choice(chosen))
    allow = rng.sample(_ALLOW_PERSONS, k=rng.randint(0, len(_ALLOW_PERSONS)))
    return "".join(chosen), allow


if HAS_HYPOTHESIS:
    _piece_strategy = st.sampled_from(
        _FAKE_PHONES
        + _FAKE_EMAILS
        + _FAKE_IDCARDS
        + _FAKE_BANKCARDS
        + _FAKE_USCCS
        + _FAKE_ADDRS
        + _FAKE_PERSONS
        + _ALLOW_PERSONS
        + _LITERALS
        + _FRAGMENTS
    )

    @settings(max_examples=200, deadline=None)
    @given(
        pieces=st.lists(_piece_strategy, min_size=0, max_size=16),
        allowlist=st.lists(st.sampled_from(_ALLOW_PERSONS), max_size=3, unique=True),
    )
    def test_acceptance_2_roundtrip_property_200_examples(
        pieces: list[str], allowlist: list[str]
    ) -> None:
        """验收标准 2（Hypothesis 200 例）：redact_for_llm 后再 restore 与原文完全一致。"""
        original = "".join(pieces)
        masked, mapping = redact_for_llm(original, allowlist=allowlist)
        assert restore(masked, mapping) == original

else:

    def test_acceptance_2_roundtrip_property_200_examples() -> None:
        """验收标准 2（200 例属性测试）：redact_for_llm 后再 restore 与原文完全一致。"""
        rng = random.Random(20261205)
        executed = 0
        for _ in range(200):
            original, allowlist = _generate_random_document(rng)
            masked, mapping = redact_for_llm(original, allowlist=allowlist)
            restored = restore(masked, mapping)
            assert restored == original, f"往返失败: orig={original!r}, masked={masked!r}, restored={restored!r}"
            executed += 1
        assert executed == 200


def test_roundtrip_extreme_edge_cases() -> None:
    """覆盖空串、纯敏感实体、多形似占位符字面量与正则特殊字符的无损往返。"""
    extremes = [
        "",
        "13800138001",
        "[PHONE_1][PHONE_2]13800138001[PHONE_3]13800138001",
        f"特殊字符 $1 \\g<0> ({_FAKE_IDCARDS[0]}) [{_FAKE_EMAILS[0]}] {_FAKE_ADDRS[0]}",
        "多行\n换行\r\n" + "；".join(_FAKE_PHONES + _FAKE_IDCARDS + _FAKE_PERSONS),
    ]
    for text in extremes:
        masked, mapping = redact_for_llm(text, allowlist=["林晓晴"])
        assert restore(masked, mapping) == text
