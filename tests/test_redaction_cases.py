"""验收标准 1：48 条全虚构文本用例（7 类每类 6 条 + 6 条防误伤负样本），验证 100% 召回、误伤 <= 2。"""

from __future__ import annotations

from dataclasses import dataclass

from app.ip.redactor import (
    ENTITY_TYPES,
    is_valid_bankcard,
    is_valid_idcard,
    is_valid_uscc,
    redact_for_llm,
    restore,
)

# ------------------------------------------------------------------ 虚构合法校验位生成器
_IDCARD_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_IDCARD_CHECK = "10X98765432"
_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_MAP = {ch: i for i, ch in enumerate(_USCC_CHARS)}
_USCC_WEIGHTS = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)


def make_fake_idcard(prefix17: str) -> str:
    total = sum(int(c) * w for c, w in zip(prefix17, _IDCARD_WEIGHTS))
    code = prefix17 + _IDCARD_CHECK[total % 11]
    assert is_valid_idcard(code)
    return code


def make_fake_uscc(prefix17: str) -> str:
    total = sum(_USCC_MAP[c] * w for c, w in zip(prefix17, _USCC_WEIGHTS))
    code = prefix17 + _USCC_CHARS[(31 - (total % 31)) % 31]
    assert is_valid_uscc(code)
    return code


def make_fake_bankcard(prefix15_to_18: str) -> str:
    for digit in range(10):
        cand = prefix15_to_18 + str(digit)
        if is_valid_bankcard(cand):
            return cand
    raise AssertionError(f"无法生成 Luhn 合法虚构卡号: {prefix15_to_18}")


@dataclass(frozen=True)
class RedactionCase:
    case_id: str
    category: str  # 7 类之一或 "NEGATIVE"
    text: str
    expected_sensitive: tuple[tuple[str, str], ...]  # ((entity_type, value), ...)
    allowlist: tuple[str, ...] = ()
    must_keep: tuple[str, ...] = ()


def build_fictional_cases() -> list[RedactionCase]:
    """构造 48 条 100% 虚构测试样本（7 类每类 6 条 = 42 条 + 6 条防误伤负样本）。"""
    id1 = make_fake_idcard("11010519900101123")
    id2 = make_fake_idcard("31011519880512456")
    id3 = make_fake_idcard("44030419921023789")
    id4 = make_fake_idcard("33010619850318234")
    id5 = make_fake_idcard("51010719950709612")
    id6 = make_fake_idcard("32010219911204881")

    bc1 = make_fake_bankcard("622202100112345678")
    bc2 = make_fake_bankcard("622848001234567890")
    bc3 = make_fake_bankcard("621700001009876543")
    bc4 = make_fake_bankcard("622588019988776")
    bc5 = make_fake_bankcard("439225881234567")
    bc6 = make_fake_bankcard("518710223344556")
    bc4_spaced = f"{bc4[:4]} {bc4[4:8]} {bc4[8:12]} {bc4[12:]}"
    bc5_dashed = f"{bc5[:4]}-{bc5[4:8]}-{bc5[8:12]}-{bc5[12:]}"

    uscc1 = make_fake_uscc("91310000MA1FL8UX1")
    uscc2 = make_fake_uscc("91110108MA01G2K93")
    uscc3 = make_fake_uscc("91440300MA5D99AB2")
    uscc4 = make_fake_uscc("91330106MA28K7CD4")
    uscc5 = make_fake_uscc("91510100MA61T8EF5")
    uscc6 = make_fake_uscc("91320594MA1W23GH6")

    return [
        # ---------------- PHONE (6) ----------------
        RedactionCase("PH-01", "PHONE", "请联系业务对接手机 13800138001 确认录制档期。", (("PHONE", "13800138001"),)),
        RedactionCase("PH-02", "PHONE", "紧急备用号码 +86 139-2233-4455，下班前可拨通。", (("PHONE", "+86 139-2233-4455"),)),
        RedactionCase("PH-03", "PHONE", "前台座机 021-58881234 负责接待访谈嘉宾。", (("PHONE", "021-58881234"),)),
        RedactionCase("PH-04", "PHONE", "总机 (010) 65559876 或分机 0755-82223344-108。", (("PHONE", "(010) 65559876"), ("PHONE", "0755-82223344-108"))),
        RedactionCase("PH-05", "PHONE", "重复出现同一号码 15811223344，再次核对仍是 15811223344。", (("PHONE", "15811223344"),)),
        RedactionCase("PH-06", "PHONE", "新媒体团队专线 0571-86667788，联系手机 18600998877。", (("PHONE", "0571-86667788"), ("PHONE", "18600998877"))),
        # ---------------- EMAIL (6) ----------------
        RedactionCase("EM-01", "EMAIL", "请将逐字稿发到 ops.demo@example.com 审校。", (("EMAIL", "ops.demo@example.com"),)),
        RedactionCase("EM-02", "EMAIL", "法务合规抄送 legal_review+ip@sample-corp.cn。", (("EMAIL", "legal_review+ip@sample-corp.cn"),)),
        RedactionCase("EM-03", "EMAIL", "剪辑素材同步给 studio-01@fictional.org.cn。", (("EMAIL", "studio-01@fictional.org.cn"),)),
        RedactionCase("EM-04", "EMAIL", "主邮箱 host.team@demo-space.net 与备份 qa@demo-space.net。", (("EMAIL", "host.team@demo-space.net"), ("EMAIL", "qa@demo-space.net"))),
        RedactionCase("EM-05", "EMAIL", "外部投递地址 media.partner@mock-domain.io 请注意查收。", (("EMAIL", "media.partner@mock-domain.io"),)),
        RedactionCase("EM-06", "EMAIL", "访谈提纲回执邮箱 feedback2026@test-club.com。", (("EMAIL", "feedback2026@test-club.com"),)),
        # ---------------- IDCARD (6) ----------------
        RedactionCase("ID-01", "IDCARD", f"受访人登记证件号 {id1}，仅用于核验进门。", (("IDCARD", id1),)),
        RedactionCase("ID-02", "IDCARD", f"协议签署人身份号码：{id2}（已核对）。", (("IDCARD", id2),)),
        RedactionCase("ID-03", "IDCARD", f"随行助理身份证 {id3} 需提前报备物业。", (("IDCARD", id3),)),
        RedactionCase("ID-04", "IDCARD", f"版权授权书附带证件 {id4}，切勿外传。", (("IDCARD", id4),)),
        RedactionCase("ID-05", "IDCARD", f"嘉宾助理证件号码 {id5} 与备选证件 {id6}。", (("IDCARD", id5), ("IDCARD", id6))),
        RedactionCase("ID-06", "IDCARD", f"核对无误的证件信息为 {id6}。", (("IDCARD", id6),)),
        # ---------------- BANKCARD (6) ----------------
        RedactionCase("BC-01", "BANKCARD", f"劳务费结算卡号为 {bc1}，开户行示例支行。", (("BANKCARD", bc1),)),
        RedactionCase("BC-02", "BANKCARD", f"对私报销收款账号 {bc2} 请财务复核。", (("BANKCARD", bc2),)),
        RedactionCase("BC-03", "BANKCARD", f"备用打款银联卡 {bc3} 已完成实名校验。", (("BANKCARD", bc3),)),
        RedactionCase("BC-04", "BANKCARD", f"带空格分组卡号 {bc4_spaced} 仅限内部结算。", (("BANKCARD", bc4_spaced),)),
        RedactionCase("BC-05", "BANKCARD", f"外币卡号 {bc5_dashed} 不应出现在模型提示词中。", (("BANKCARD", bc5_dashed),)),
        RedactionCase("BC-06", "BANKCARD", f"采购专卡 {bc6} 用于支付摄影棚押金。", (("BANKCARD", bc6),)),
        # ---------------- USCC (6) ----------------
        RedactionCase("US-01", "USCC", f"合作企业统一社会信用代码 {uscc1} 已开票。", (("USCC", uscc1),)),
        RedactionCase("US-02", "USCC", f"开票税号（信用代码）：{uscc2}。", (("USCC", uscc2),)),
        RedactionCase("US-03", "USCC", f"甲方主体代码 {uscc3} 与乙方主体代码 {uscc4}。", (("USCC", uscc3), ("USCC", uscc4))),
        RedactionCase("US-04", "USCC", f"工商备案社会信用代码 {uscc4} 核验通过。", (("USCC", uscc4),)),
        RedactionCase("US-05", "USCC", f"供应链伙伴信用代码 {uscc5} 需同步归档。", (("USCC", uscc5),)),
        RedactionCase("US-06", "USCC", f"联合出品方统一社会信用代码为 {uscc6}。", (("USCC", uscc6),)),
        # ---------------- ADDR (6) ----------------
        RedactionCase("AD-01", "ADDR", "线下录制地点在上海市浦东新区世纪大道1088号3栋1205室。", (("ADDR", "上海市浦东新区世纪大道1088号3栋1205室"),)),
        RedactionCase("AD-02", "ADDR", "请将样书寄到北京市朝阳区建国路89号院2号楼801室。", (("ADDR", "北京市朝阳区建国路89号院2号楼801室"),)),
        RedactionCase("AD-03", "ADDR", "访谈棚位于深圳市南山区科技园南区高新南一道28号5层。", (("ADDR", "深圳市南山区科技园南区高新南一道28号5层"),)),
        RedactionCase("AD-04", "ADDR", "会客厅门牌号是杭州市西湖区文三路478号A座1602室。", (("ADDR", "杭州市西湖区文三路478号A座1602室"),)),
        RedactionCase("AD-05", "ADDR", "备选场地在成都市高新区天府大道中段666号1栋902室。", (("ADDR", "成都市高新区天府大道中段666号1栋902室"),)),
        RedactionCase("AD-06", "ADDR", "物料仓库位于南京市鼓楼区中山北路215号4楼。", (("ADDR", "南京市鼓楼区中山北路215号4楼"),)),
        # ---------------- PERSON (6，含 allowlist 豁免) ----------------
        RedactionCase(
            "PE-01",
            "PERSON",
            "今天主持人林晓晴邀请嘉宾顾承泽聊增长，期间提到朋友张明远刚完成转型。",
            (("PERSON", "张明远"),),
            allowlist=("林晓晴", "顾承泽"),
            must_keep=("林晓晴", "顾承泽"),
        ),
        RedactionCase(
            "PE-02",
            "PERSON",
            "陈思远在播客里回忆，早年和老同事王建国一起跑过华东渠道。",
            (("PERSON", "王建国"),),
            allowlist=("陈思远",),
            must_keep=("陈思远",),
        ),
        RedactionCase(
            "PE-03",
            "PERSON",
            "主持人苏婉清提问后，嘉宾周泊言提到财务顾问刘志强给过很好的建议。",
            (("PERSON", "刘志强"),),
            allowlist=("苏婉清", "周泊言"),
            must_keep=("苏婉清", "周泊言"),
        ),
        RedactionCase(
            "PE-04",
            "PERSON",
            "当时李海涛负责供应链，赵文博协助把样机送到了展会现场。",
            (("PERSON", "李海涛"), ("PERSON", "赵文博")),
        ),
        RedactionCase(
            "PE-05",
            "PERSON",
            "授权嘉宾沈知行分享了复盘，未授权旁听的黄国栋在场外补充了意见。",
            (("PERSON", "黄国栋"),),
            allowlist=("沈知行",),
            must_keep=("沈知行",),
        ),
        RedactionCase(
            "PE-06",
            "PERSON",
            "运营复盘提到孙伟杰和郑晓东两位外部顾问，主持人许宁全程主持。",
            (("PERSON", "孙伟杰"), ("PERSON", "郑晓东")),
            allowlist=("许宁",),
            must_keep=("许宁",),
        ),
        # ---------------- NEGATIVE 防误伤负样本 (6) ----------------
        RedactionCase(
            "NG-01",
            "NEGATIVE",
            "本季度会员空间活动订单号 ORD-20261205-0088，版本号 v2.14.0 已发布。",
            (),
            must_keep=("ORD-20261205-0088", "v2.14.0"),
        ),
        RedactionCase(
            "NG-02",
            "NEGATIVE",
            "会议定于 2026-12-05 下午 14:30 在上海陆家嘴和北京朝阳两地连线举行。",
            (),
            must_keep=("2026-12-05", "上海陆家嘴", "北京朝阳"),
        ),
        RedactionCase(
            "NG-03",
            "NEGATIVE",
            "主持人林晓晴与授权嘉宾顾承泽围绕产业资源连接与品牌内容运营展开深度对话。",
            (),
            allowlist=("林晓晴", "顾承泽"),
            must_keep=("林晓晴", "顾承泽"),
        ),
        RedactionCase(
            "NG-04",
            "NEGATIVE",
            "参考指标：年度续费率 86.5%，单场沙龙到场人数 45 人，预算 120000 元。",
            (),
            must_keep=("86.5%", "120000"),
        ),
        RedactionCase(
            "NG-05",
            "NEGATIVE",
            "非合法校验位编号 110105199001011230 与随机流水 8888888888888888 不应误判。",
            (),
            must_keep=("110105199001011230", "8888888888888888"),
        ),
        RedactionCase(
            "NG-06",
            "NEGATIVE",
            "内容策划团队将从播客音频中提炼 3 条核心金句，用于公众号图文与短视频脚本。",
            (),
            must_keep=("内容策划团队", "播客音频", "公众号图文"),
        ),
    ]


def test_acceptance_1_48_fictional_cases_100_percent_recall_and_low_false_positives() -> None:
    """验收标准 1：>=40 条虚构用例（每类 >=5 条）召回率 100%，误伤 <=2 条。"""
    cases = build_fictional_cases()
    positive_cases = [c for c in cases if c.category != "NEGATIVE"]
    assert len(cases) >= 40
    for etype in ENTITY_TYPES:
        cat_count = sum(1 for c in positive_cases if c.category == etype)
        assert cat_count >= 5, f"{etype} 类别样本不足 5 条: {cat_count}"

    total_expected = 0
    total_recalled = 0
    false_positives = 0
    missed_details: list[str] = []
    fp_details: list[str] = []

    for case in cases:
        masked, mapping = redact_for_llm(case.text, allowlist=case.allowlist)
        # 无损往返校验
        assert restore(masked, mapping) == case.text, f"{case.case_id} 往返不一致"

        # 统计期望实体召回
        expected_pairs = set(case.expected_sensitive)
        actual_pairs = {
            (token.strip("[]").rsplit("_", 1)[0], orig_val)
            for token, orig_val in mapping.items()
        }
        for etype, orig_val in expected_pairs:
            total_expected += 1
            if (etype, orig_val) in actual_pairs and orig_val not in masked:
                total_recalled += 1
            else:
                missed_details.append(f"{case.case_id}: missed ({etype}, {orig_val!r}), masked={masked!r}")

        # 统计误伤（多余的脱敏映射或必须保留词被脱敏）
        extra = actual_pairs - expected_pairs
        if extra:
            false_positives += len(extra)
            fp_details.append(f"{case.case_id}: extra={extra}")
        for keep in case.must_keep:
            assert keep in masked, f"{case.case_id}: 应保留文本 {keep!r} 被误伤，masked={masked!r}"

    recall = total_recalled / total_expected if total_expected else 1.0
    print(
        f"\n[REDACTION REPORT] cases={len(cases)} (pos={len(positive_cases)}, neg={len(cases)-len(positive_cases)}), "
        f"entities={total_recalled}/{total_expected} (recall={recall:.2%}), false_positives={false_positives}"
    )
    assert not missed_details, "存在漏检:\n" + "\n".join(missed_details)
    assert recall == 1.0
    assert false_positives <= 2, f"误伤超限 ({false_positives} > 2): {fp_details}"


def test_same_value_maps_to_same_placeholder_and_avoids_existing_literal() -> None:
    """同一原值多次出现映射到同一占位符；原文自带 [PHONE_1] 时新编号自动避让且无损回填。"""
    text = "模板示例 [PHONE_1]；客户手机 13800138001，确认还是 13800138001，备用 13900139002。"
    masked, mapping = redact_for_llm(text)

    assert "[PHONE_1]" not in mapping  # 避让原文已有字面量
    assert mapping["[PHONE_2]"] == "13800138001"
    assert mapping["[PHONE_3]"] == "13900139002"
    assert masked.count("[PHONE_2]") == 2
    assert restore(masked, mapping) == text
