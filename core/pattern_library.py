"""预置 DLP 模式库。

每一条都必须能通过 core.scm_dialect 的方言校验 —— tests 里有强制断言。
自带正/负样例,既作文档,也作回归语料。

字段设计对齐 SCM custom data pattern 的实际结构:
正则之外还需要 proximity keyword 与 confidence,只给正则会让误报率失控。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class DlpPattern:
    """一条可直接映射为 SCM data pattern 的模式定义。"""

    id: str
    name: str
    category: str
    regex: str
    description: str = ""
    # 用于自然语言匹配的触发词(中英文都要,客户可能任一种表达)
    keywords: List[str] = field(default_factory=list)
    # SCM proximity keywords:出现在匹配附近可提升置信度
    proximity_keywords: List[str] = field(default_factory=list)
    proximity_distance: int = 200
    positive_samples: List[str] = field(default_factory=list)
    negative_samples: List[str] = field(default_factory=list)
    # 该模式是否需要在目标租户上实测确认(例如含非 ASCII 字符)
    needs_verification: bool = False
    notes: str = ""


LIBRARY: List[DlpPattern] = [
    # --- 中国 PII ---------------------------------------------------
    DlpPattern(
        id="cn_id_card",
        name="中国居民身份证号",
        category="PII/CN",
        regex=r"[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]",
        description="18 位居民身份证号,含出生日期合法性约束与校验位。",
        keywords=["身份证", "身份证号", "居民身份证", "id card", "national id", "身份証"],
        proximity_keywords=["身份证", "身份证号", "证件号", "ID Card", "identity"],
        positive_samples=["110101199003077758", "44030119851201123X"],
        negative_samples=["123456789012345678", "11010119900307775"],
        notes="末位可为 X/x。已按 SCM 大小写敏感规则用 [0-9Xx] 显式覆盖,无需 (?i)。",
    ),
    DlpPattern(
        id="cn_mobile",
        name="中国大陆手机号",
        category="PII/CN",
        regex=r"\b1[3-9]\d{9}\b",
        description="11 位手机号,1 开头且第二位为 3-9。",
        keywords=["手机号", "手机", "电话", "联系方式", "mobile", "phone"],
        proximity_keywords=["手机", "电话", "联系", "Mobile", "Tel"],
        positive_samples=["13800138000", "18612345678"],
        negative_samples=["12345678901", "1381234567"],
    ),
    DlpPattern(
        id="cn_bank_card",
        name="中国银行卡号",
        category="Financial/CN",
        regex=r"\b[3-6]\d{15,18}\b",
        description="16-19 位银行卡号。范围较宽,强烈建议配合邻近关键词使用。",
        keywords=["银行卡", "储蓄卡", "信用卡", "卡号", "bank card"],
        proximity_keywords=["银行卡", "卡号", "开户", "账号", "Card"],
        positive_samples=["6222021234567890123", "4367421234567890"],
        negative_samples=["123456", "62220212345"],
        notes="宽泛模式,单独使用误报率高,proximity keyword 是必需而非可选。",
    ),
    DlpPattern(
        id="cn_uscc",
        name="统一社会信用代码",
        category="Business/CN",
        regex=r"\b[0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10}\b",
        description="18 位统一社会信用代码,排除易混淆字母 I/O/S/V/Z。",
        keywords=["统一社会信用代码", "信用代码", "营业执照", "USCC"],
        proximity_keywords=["统一社会信用代码", "营业执照", "纳税人识别号"],
        positive_samples=["91110108MA01ABCD9X"],
        negative_samples=["911101080000000000000"],
    ),
    DlpPattern(
        id="cn_passport",
        name="中国护照号",
        category="PII/CN",
        regex=r"\b[EG][A-Z0-9]\d{7}\b",
        description="E/G 开头的普通护照号。",
        keywords=["护照", "护照号", "passport"],
        proximity_keywords=["护照", "Passport", "出入境"],
        positive_samples=["E12345678", "EA1234567", "G12345678"],
        negative_samples=["A12345678", "E1234567"],
    ),

    # --- 国际 PII / 金融 --------------------------------------------
    DlpPattern(
        id="us_ssn",
        name="美国社会安全号 (SSN)",
        category="PII/US",
        regex=r"\b\d{3}-\d{2}-\d{4}\b",
        description="带连字符的标准 SSN 格式。",
        keywords=["ssn", "social security", "社会安全号"],
        proximity_keywords=["SSN", "Social Security", "Taxpayer"],
        positive_samples=["123-45-6789"],
        negative_samples=["12-345-6789", "123456789"],
    ),
    DlpPattern(
        id="credit_card_visa_mc",
        name="信用卡号 (Visa / MasterCard)",
        category="Financial",
        regex=r"\b[45]\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b",
        description="16 位 Visa(4 开头)或 MasterCard(5 开头),允许空格/连字符分隔。",
        keywords=["信用卡", "credit card", "visa", "mastercard", "银行卡号", "pci"],
        proximity_keywords=["Card", "Credit", "CVV", "Expiry", "信用卡", "有效期"],
        positive_samples=["4111111111111111", "5500 0000 0000 0004", "4111-1111-1111-1111"],
        negative_samples=["6011111111111117", "411111111111"],
        notes="不含 Luhn 校验 —— SCM 正则无法表达算术校验,误报需靠 proximity keyword 压制。",
    ),
    DlpPattern(
        id="email",
        name="电子邮箱地址",
        category="PII",
        regex=r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        description="通用邮箱地址。",
        keywords=["邮箱", "email", "电子邮件", "mail"],
        proximity_keywords=["Email", "邮箱", "联系人"],
        positive_samples=["zhang.san@example.com", "a_b+c@sub.domain.cn"],
        negative_samples=["not-an-email", "@example.com"],
    ),
    DlpPattern(
        id="ipv4",
        name="IPv4 地址",
        category="Network",
        regex=r"\b(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
        description="点分十进制 IPv4,各段限定 0-255。",
        keywords=["ip", "ip地址", "ipv4", "内网地址"],
        proximity_keywords=["IP", "Host", "Server", "地址"],
        positive_samples=["192.168.1.1", "10.0.0.255"],
        negative_samples=["999.1.1.1", "192.168.1"],
    ),

    # --- 凭证与密钥 --------------------------------------------------
    DlpPattern(
        id="aws_access_key_id",
        name="AWS Access Key ID",
        category="Secret",
        regex=r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
        description="AWS 长期(AKIA)或临时(ASIA)访问密钥 ID。",
        keywords=["aws", "access key", "密钥", "云凭证", "accesskey"],
        proximity_keywords=["aws_access_key_id", "AWS", "credentials"],
        positive_samples=["AKIAIOSFODNN7EXAMPLE", "ASIAY34FZKBOKMUTVV7A"],
        negative_samples=["AKIA123", "akiaiosfodnn7example"],
        notes="AWS Key ID 恒为大写,故刻意不加 (?i),避免扩大误报面。",
    ),
    DlpPattern(
        id="private_key_pem",
        name="PEM 私钥文件头",
        category="Secret",
        regex=r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----",
        description="RSA/EC/OPENSSH 等各类 PEM 私钥的起始标记。",
        keywords=["私钥", "private key", "pem", "证书", "ssh key"],
        proximity_keywords=["PRIVATE KEY", "BEGIN", "id_rsa"],
        positive_samples=[
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        ],
        negative_samples=["-----BEGIN CERTIFICATE-----", "-----BEGIN PUBLIC KEY-----"],
    ),
    DlpPattern(
        id="jwt_token",
        name="JWT 令牌",
        category="Secret",
        regex=r"\beyJ[a-zA-Z0-9_-]{8,}\.eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}",
        description="三段式 JWT,头两段为 base64url 编码的 JSON(恒以 eyJ 开头)。",
        keywords=["jwt", "token", "令牌", "bearer"],
        proximity_keywords=["Bearer", "Authorization", "token"],
        positive_samples=[
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        ],
        negative_samples=["abc.def.ghi"],
    ),
    DlpPattern(
        id="generic_api_secret_assignment",
        name="代码中的硬编码密钥赋值",
        category="Secret",
        regex=r"(?i)(api[_-]?key|secret|passwd|password|token)[\"' ]{0,4}[:=][\"' ]{0,4}[a-zA-Z0-9/+_-]{12,}",
        description="源码/配置中形如 api_key = \"xxxxx\" 的硬编码凭证赋值。",
        keywords=["硬编码", "密钥", "api key", "密码", "凭证", "hardcoded secret"],
        proximity_keywords=["config", "env", "credentials"],
        positive_samples=[
            'api_key = "aB3dEfGh1jKlMnOpQr"',
            "password: sup3rS3cretValue99",
            'SECRET="xY9-zabcdefghijkl"',
        ],
        negative_samples=["password = 123", "api_key = None"],
        notes="用 [\"' ]{0,4} 而非 \\s* 与惰性量词,以符合 SCM 方言。",
    ),

    # --- 医疗 / 内部标识 ---------------------------------------------
    DlpPattern(
        id="cn_medical_record",
        name="病历号 / 就诊卡号",
        category="Health/CN",
        regex=r"\b(ZY|MZ|JZ)\d{8,12}\b",
        description="常见住院(ZY)/门诊(MZ)/急诊(JZ)前缀的病历号。各院实际格式差异大。",
        keywords=["病历", "病历号", "就诊", "住院号", "medical record"],
        proximity_keywords=["病历号", "住院号", "就诊卡", "患者"],
        positive_samples=["ZY202400012345", "MZ20240001"],
        negative_samples=["AB20240001"],
        needs_verification=True,
        notes="医院自定义格式差异极大,建议改用『样例归纳』路径为该客户定制。",
    ),
]


_BY_ID: Dict[str, DlpPattern] = {p.id: p for p in LIBRARY}


def get(pattern_id: str) -> Optional[DlpPattern]:
    return _BY_ID.get(pattern_id)


def all_patterns() -> List[DlpPattern]:
    return list(LIBRARY)


def categories() -> List[str]:
    return sorted({p.category for p in LIBRARY})
