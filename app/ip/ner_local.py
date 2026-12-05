"""本地离线中文人名 NER 识别层（基于 jieba.posseg，零外网调用、零境外 SDK）。"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from typing import Iterable

import jieba
import jieba.posseg as pseg

# 静默 jieba 启动日志，避免污染业务日志与测试输出
jieba.setLogLevel(logging.WARNING)

# 常见单字与复姓集合，用于过滤 jieba nr 词性中的非人名误报
_COMPOUND_SURNAMES = frozenset({
    "欧阳", "司马", "上官", "诸葛", "东方", "皇甫", "慕容", "夏侯", "公孙",
    "令狐", "宇文", "长孙", "轩辕", "司徒", "端木", "南宫", "百里", "呼延",
})

_COMMON_SURNAMES = frozenset(
    "赵钱孙李周吴郑王冯陈褚卫蒋沈韩杨朱秦尤许何吕施张孔曹严华金魏陶姜"
    "戚谢邹喻柏水窦章云苏潘葛奚范彭郎鲁韦昌马苗凤花方俞任袁柳酆鲍史唐"
    "费廉岑薛雷贺倪汤滕殷罗毕郝邬安常乐于时傅皮卞齐康伍余元卜顾孟平黄"
    "和穆萧尹姚邵湛汪祁毛禹狄米贝明臧计伏成戴谈宋茅庞熊纪舒屈项祝董梁"
    "杜阮蓝闵席季麻强贾路娄危江童颜郭梅盛林刁钟徐邱骆高夏蔡田樊胡凌霍"
    "虞万支柯昝管卢莫经房裘缪干解应宗丁宣贲邓郁单杭洪包诸左石崔吉钮龚"
    "程嵇邢滑裴陆荣翁荀羊於惠甄曲家封芮羿储靳汲邴糜松井段富巫乌焦巴弓"
    "牧隗山谷车侯宓蓬全郗班仰秋仲伊宫宁仇栾暴甘钭厉戎祖武符刘景詹束龙"
    "叶幸司韶郜黎蓟薄印宿白怀蒲邰从鄂索咸籍赖卓蔺屠蒙池乔阴郁胥能苍双"
    "闻莘党翟谭贡劳逄姬申扶堵冉宰郦雍却璩桑桂濮牛寿通边扈燕冀郏浦尚农"
    "温别庄晏柴瞿阎充慕连茹习宦艾鱼容向古易慎戈廖庾终暨居衡步都耿满弘"
    "匡国文寇广禄阙东欧殳沃利蔚越夔隆师巩厍聂晁勾敖融冷訾辛阚那简饶空"
    "曾毋沙乜养鞠须丰巢关蒯相查后荆红游竺权逯盖益桓公万俟司马上官欧阳"
    "夏侯诸葛闻人东方赫连皇甫尉迟公羊澹台公冶宗政濮阳淳于单于太叔申屠"
    "公孙仲孙轩辕令狐钟离宇文长孙慕容鲜于闾丘司徒司空亓官司寇仉督子车"
    "颛孙端木巫马公西漆雕乐正壤驷公良拓跋夹谷宰父谷梁晋楚闫法汝鄢涂钦"
    "段干百里东郭南门呼延归海羊舌微生岳帅缑亢况后有琴梁丘左丘东门西门"
    "商牟佘佴伯赏南宫墨哈谯笪年爱阳佟第五言福"
)

# 业务语境高频普通词/称谓/地名/概念词，避免被 nr 误报为第三方人名
_NON_PERSON_STOPWORDS = frozenset({
    "主持人", "嘉宾", "老师", "先生", "女士", "经理", "总监", "董事", "董事长",
    "创始人", "合伙人", "顾问", "专家", "律师", "医生", "教授", "博士", "校长",
    "会员", "客户", "企业", "公司", "集团", "平台", "空间", "会所", "社区",
    "中国", "北京", "上海", "深圳", "广州", "杭州", "成都", "苏州", "南京",
    "武汉", "重庆", "天津", "西安", "长沙", "青岛", "厦门", "宁波", "无锡",
    "浦东", "朝阳", "海淀", "南山", "福田", "徐汇", "静安", "黄浦", "西湖",
    "陆家嘴", "中关村", "张江", "前海", "滨江", "高新", "园区", "大厦", "中心",
    "方案", "项目", "合同", "协议", "服务", "系统", "模型", "数据", "产品",
    "市场", "运营", "招商", "财务", "法务", "行政", "人力", "技术", "研发",
    "商务", "合作", "行业", "产业", "资本", "基金", "投资", "融资", "股权",
    "明月", "平安", "和平", "建设", "发展", "文明", "时代", "未来", "东方",
    "高管", "同学", "朋友", "同事", "大家", "各位", "我们", "你们", "他们",
    "本人", "对方", "甲方", "乙方", "丙方", "官方", "主办方", "承办方",
})

# 人名不应以典型普通后缀/动词/机构字结尾或纯数字英文
_CHINESE_ONLY_RE = re.compile(r"^[\u4e00-\u9fff]{2,4}$")
_BAD_SUFFIXES = frozenset("市区县省路街巷弄号楼室院村镇乡社部委局厅司行馆站港湾")
_NON_NAME_TRAIL_CHARS = frozenset("在的了和与是说到给被把从向将刚也都就很不未能要对于以等及或并聊问请让看做去来有没")
_TITLE_FOLLOW_RE = re.compile(
    r"(?<![\u4e00-\u9fff])(?P<name>[\u4e00-\u9fff]{2,3})(?=(?:总|老师|先生|女士|经理|总监|主任|律师|博士|教授|提到|表示|说|介绍|负责|联系|签|帮|告诉|发来|透露))"
)
_CONTEXT_LEAD_RE = re.compile(
    r"(?:朋友|同事|老同事|伙伴|顾问|助理|访客|旁听的|受访人|外部人士)(?P<name>[\u4e00-\u9fff]{2,3})(?=[，。；：、！？\s在刚也都就和与向从被把给说提负协补完])"
)


@dataclass(frozen=True, slots=True)
class PersonSpan:
    """本地 NER 识别到的人名区间。"""

    start: int
    end: int
    text: str


class LocalChinesePersonNER:
    """基于本地离线 jieba.posseg 词性标注 + 姓氏/语境校验的中文第三方人名识别器。"""

    def __init__(self, user_dict_path: str | None = None) -> None:
        dict_path = user_dict_path or os.getenv("IP_NER_USER_DICT")
        self._tokenizer = pseg.POSTokenizer(jieba.Tokenizer())
        if dict_path and os.path.isfile(dict_path):
            self._tokenizer.tokenizer.load_userdict(dict_path)

    @staticmethod
    def _is_plausible_person_name(word: str) -> bool:
        if not _CHINESE_ONLY_RE.match(word):
            return False
        if word in _NON_PERSON_STOPWORDS:
            return False
        if word[-1] in _BAD_SUFFIXES:
            return False
        if len(word) == 4:
            return word[:2] in _COMPOUND_SURNAMES
        if len(word) in (2, 3):
            return word[0] in _COMMON_SURNAMES or word[:2] in _COMPOUND_SURNAMES
        return False

    def detect_persons(
        self,
        text: str,
        allowlist: Iterable[str] | None = None,
        excluded_ranges: Iterable[tuple[int, int]] = (),
    ) -> list[PersonSpan]:
        """识别文本中的第三方人名，严格豁免 allowlist 与已占用的结构化实体区间。"""
        if not text:
            return []

        allow_set = {name.strip() for name in (allowlist or ()) if name and name.strip()}
        blocked_ranges = list(excluded_ranges)

        # 把 allowlist 中的主持人/嘉宾出现位置加入保护区间，避免被切分误伤
        for allowed in sorted(allow_set, key=len, reverse=True):
            start_idx = 0
            while True:
                pos = text.find(allowed, start_idx)
                if pos == -1:
                    break
                blocked_ranges.append((pos, pos + len(allowed)))
                start_idx = pos + len(allowed)

        def _overlaps_blocked(s: int, e: int) -> bool:
            return any(not (e <= bs or s >= be) for bs, be in blocked_ranges)

        found: dict[tuple[int, int], PersonSpan] = {}

        # 1) 本地离线 jieba.posseg 词性标注识别 nr（中文人名），并修复「2 字 nr + 1 字尾名」被切碎的情况
        pairs = list(self._tokenizer.cut(text))
        spans_meta: list[tuple[int, int, str, str]] = []
        cursor = 0
        for pair in pairs:
            s = cursor
            e = cursor + len(pair.word)
            spans_meta.append((s, e, pair.word, pair.flag))
            cursor = e

        idx = 0
        while idx < len(spans_meta):
            start, end, word, flag = spans_meta[idx]
            if flag == "nr":
                # 若 2 字 nr 后紧跟单字中文名字尾字（如 黄国/nr + 栋/n），自动合并为 3 字全名
                if (
                    len(word) == 2
                    and idx + 1 < len(spans_meta)
                    and len(spans_meta[idx + 1][2]) == 1
                    and re.match(r"^[\u4e00-\u9fff]$", spans_meta[idx + 1][2])
                    and spans_meta[idx + 1][2] not in _NON_NAME_TRAIL_CHARS
                    and spans_meta[idx + 1][2] not in _BAD_SUFFIXES
                    and spans_meta[idx + 1][3] in ("n", "ng", "nr", "nz", "a", "ag", "v", "vg", "x", "j")
                ):
                    merged_word = word + spans_meta[idx + 1][2]
                    merged_end = spans_meta[idx + 1][1]
                    if (
                        merged_word not in allow_set
                        and not _overlaps_blocked(start, merged_end)
                        and self._is_plausible_person_name(merged_word)
                    ):
                        found[(start, merged_end)] = PersonSpan(start=start, end=merged_end, text=merged_word)
                        idx += 2
                        continue

                if word not in allow_set and not _overlaps_blocked(start, end):
                    if self._is_plausible_person_name(word):
                        found[(start, end)] = PersonSpan(start=start, end=end, text=word)
            idx += 1

        # 2) 前导人物语境补全（如「朋友张明远刚完成转型」中被切为 单字姓+名）
        for match in _CONTEXT_LEAD_RE.finditer(text):
            name = match.group("name")
            s, e = match.span("name")
            if name in allow_set or _overlaps_blocked(s, e):
                continue
            if any(not (e <= fs or s >= fe) for fs, fe in found):
                continue
            if self._is_plausible_person_name(name):
                found[(s, e)] = PersonSpan(start=s, end=e, text=name)

        # 3) 后置称谓/动作语境补全
        for match in _TITLE_FOLLOW_RE.finditer(text):
            name = match.group("name")
            s, e = match.span("name")
            if name in allow_set or _overlaps_blocked(s, e):
                continue
            if any(not (e <= fs or s >= fe) for fs, fe in found):
                continue
            if self._is_plausible_person_name(name):
                tokens = list(self._tokenizer.cut(name))
                if len(tokens) == 1 and tokens[0].flag not in ("nr", "n", "x", "nz", "nrt"):
                    continue
                found[(s, e)] = PersonSpan(start=s, end=e, text=name)

        return sorted(found.values(), key=lambda sp: (sp.start, -(sp.end - sp.start)))
