"""SCM 客户端:认证、读取、diff、下发。

认证部分依据官方文档写实(pan.dev / Access Tokens):
  POST https://auth.apps.paloaltonetworks.com/oauth2/access_token
  Basic Auth(client_id:client_secret) + grant_type=client_credentials
  + scope=tsg_id:<TSG_ID>,token 有效期 15 分钟。
  配置 API base:https://api.strata.paloaltonetworks.com

关于 data pattern 配置端点:
  截至 2026-09-07,公开文档只能确认 Enterprise DLP 的 **incident** API,
  data pattern 的配置端点路径无法从公开文档核实。因此这里不臆造路径 ——
  端点做成可配置项,并提供 discover_endpoint() 供拿到凭证后实测确认。
  宁可让这一步显式待办,也不要写一个看起来能跑、实则 404 的常量。

零第三方依赖:用标准库 urllib,让 core 保持纯净。
"""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

AUTH_URL = "https://auth.apps.paloaltonetworks.com/oauth2/access_token"
API_BASE = "https://api.strata.paloaltonetworks.com"
TOKEN_LIFETIME_S = 15 * 60
# 提前 60 秒续期,避免请求途中过期
TOKEN_REFRESH_MARGIN_S = 60

VALID_REGIONS = {
    "americas", "au", "ca", "de", "europe", "in", "jp", "sg", "uk",
}

# ============================================================================
# 端点(2026-09-09 实测打通)
#
# Enterprise DLP 有**独立的 API 域名**,与 SCM 的配置 API 完全不同:
#
#     https://api.dlp.paloaltonetworks.com/v2/api/data-patterns
#     https://api.dlp.paloaltonetworks.com/v2/api/data-profiles
#
# 认证复用同一套 SASE OAuth2 token(见 ScmAuth),superuser 角色即可。
#
# 走过的弯路值得记下来,避免重蹈:
#   /sse/config/v1/data-patterns      → 403   资源名和 base 都不对
#   /config/security/v1/data-objects  → 500   SDK 里的正确资源名,但那是
#                                             Prisma Access 的配置 API,
#                                             该租户没有配置服务实例
#   /config/objects/v1/*、/config/network/v1/* → 全部 500,同上
#
# 早期把 403 判成"缺 DLP 授权"是错的:那只是网关不认识那条路由。
# 授权自始至终是够的,真正的问题是端点找错了域名。
# ============================================================================

DLP_API_BASE = "https://api.dlp.paloaltonetworks.com"
DATA_PATTERNS_PATH = "/v2/api/data-patterns"
DATA_PROFILES_PATH = "/v2/api/data-profiles"
INCIDENTS_PATH = "/v2/api/incidents"
# 服务端为 Spring 风格分页,默认每页 25
DEFAULT_PAGE_SIZE = 100

# DELETE 是软删除:对象被改名为 <name>_archived_<时间戳> 并置 status=deleted。
# 这解释了 UI 中 "_archived_" 为何是保留字。已删对象仍会出现在列表接口里,
# 必须按 status 过滤 —— 否则它们会污染列表、混进 diff,
# 甚至让 push 去 PUT 更新一个已归档的对象。
STATUS_ACTIVE = "active"
STATUS_DELETED = "deleted"
ARCHIVED_MARKER = "_archived_"


def build_pattern_payload(
    name: str,
    regexes: List[str],
    proximity_keywords: Optional[List[str]] = None,
    description: str = "",
    proximity_distance: int = 200,
    weights: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """构造 Enterprise DLP 的 data pattern 下发体。

    结构取自租户上真实对象的 GET 响应,不是猜的。
    注意 regexes 是数组且每条带 weight —— UI 上的 Basic/Weighted 之分,
    在 API 层就体现为 weight 是否全为 1。
    """
    rx = list(regexes)
    w = weights or [1] * len(rx)
    return {
        "name": name,
        "description": description or "",
        "type": "custom",
        "detection_config": {"technique": "regex"},
        "matching_rules": {
            "delimiter": ";",
            "proximity_distance": proximity_distance,
            "proximity_keywords": list(proximity_keywords or []),
            "regexes": [
                {"regex": r, "weight": w[i] if i < len(w) else 1}
                for i, r in enumerate(rx)
            ],
            "metadata_criteria": None,
        },
    }


class ScmError(RuntimeError):
    pass


@dataclass
class ScmCredentials:
    client_id: str
    client_secret: str
    tsg_id: str
    region: Optional[str] = None

    def validate(self) -> List[str]:
        problems = []
        if not self.client_id:
            problems.append("缺少 client_id")
        if not self.client_secret:
            problems.append("缺少 client_secret")
        if not self.tsg_id:
            problems.append("缺少 tsg_id")
        if self.region and self.region not in VALID_REGIONS:
            problems.append(
                f"region '{self.region}' 无效,应为:{', '.join(sorted(VALID_REGIONS))}"
            )
        return problems


class ScmAuth:
    """OAuth2 client_credentials token 管理,自动续期。"""

    def __init__(self, creds: ScmCredentials, timeout: float = 20.0) -> None:
        problems = creds.validate()
        if problems:
            raise ScmError("凭证不完整:" + "; ".join(problems))
        self.creds = creds
        self.timeout = timeout
        self._token: Optional[str] = None
        self._expires_at: float = 0.0

    def token(self) -> str:
        if self._token and time.time() < self._expires_at - TOKEN_REFRESH_MARGIN_S:
            return self._token
        return self._refresh()

    def _refresh(self) -> str:
        body = urllib.parse.urlencode(
            {
                "grant_type": "client_credentials",
                "scope": f"tsg_id:{self.creds.tsg_id}",
            }
        ).encode()
        basic = base64.b64encode(
            f"{self.creds.client_id}:{self.creds.client_secret}".encode()
        ).decode()
        req = urllib.request.Request(
            AUTH_URL,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Basic {basic}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:400]
            raise ScmError(
                f"获取 access token 失败(HTTP {exc.code})。"
                f"请检查 client_id / client_secret / tsg_id 是否匹配,"
                f"以及该服务账号是否已分配角色。响应:{detail}"
            ) from exc
        except urllib.error.URLError as exc:
            raise ScmError(f"无法连接认证服务:{exc.reason}") from exc

        token = payload.get("access_token")
        if not token:
            raise ScmError(f"认证响应中没有 access_token:{payload}")
        self._token = token
        self._expires_at = time.time() + int(payload.get("expires_in", TOKEN_LIFETIME_S))
        return token

    def headers(self) -> Dict[str, str]:
        h = {
            "Authorization": f"Bearer {self.token()}",
            "Content-Type": "application/json",
        }
        if self.creds.region:
            h["x-panw-region"] = self.creds.region
        return h


# --- 配置 diff ----------------------------------------------------------

DIFF_ADDED = "added"
DIFF_REMOVED = "removed"
DIFF_MODIFIED = "modified"
DIFF_UNCHANGED = "unchanged"

# 参与 diff 的字段。刻意显式列出而非遍历所有键:
# SCM 返回体里含 created_at / modified_by 等元数据,纳入 diff 会产生噪声。
DIFF_FIELDS = (
    "name",
    "description",
    "regex",
    "proximity_keywords",
    "proximity_distance",
    "pattern_type",
)


@dataclass
class FieldDiff:
    field: str
    change: str
    before: Any = None
    after: Any = None


@dataclass
class PatternDiff:
    """一条 data pattern 的变更预览,供人工确认。"""

    name: str
    change: str  # added / modified / unchanged
    fields: List[FieldDiff] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return self.change != DIFF_UNCHANGED

    def render(self) -> str:
        if self.change == DIFF_ADDED:
            head = f"+ 新建 data pattern「{self.name}」"
        elif self.change == DIFF_MODIFIED:
            head = f"~ 修改 data pattern「{self.name}」"
        else:
            return f"= 「{self.name}」无变更"
        lines = [head]
        for f in self.fields:
            if f.change == DIFF_ADDED:
                lines.append(f"    + {f.field}: {f.after!r}")
            elif f.change == DIFF_REMOVED:
                lines.append(f"    - {f.field}: {f.before!r}")
            elif f.change == DIFF_MODIFIED:
                lines.append(f"    ~ {f.field}:")
                lines.append(f"        旧: {f.before!r}")
                lines.append(f"        新: {f.after!r}")
        return "\n".join(lines)


def normalize_dlp_pattern(obj: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """把 Enterprise DLP API 的对象拍平成本项目的中间格式。

    API 里正则藏在 matching_rules.regexes[] 中,而 diff 比较的是扁平字段。
    不做这层转换,diff 会把"修改现有 pattern"错报成"新建" —— 对着真实租户
    做变更预览时,这种错误会直接误导人工确认。
    """
    if obj is None:
        return None
    mr = obj.get("matching_rules") or {}
    regexes = mr.get("regexes") or []
    weights = [r.get("weight", 1) for r in regexes]
    return {
        "name": obj.get("name"),
        "description": obj.get("description") or "",
        "regex": "\n".join(r.get("regex", "") for r in regexes),
        "proximity_keywords": list(mr.get("proximity_keywords") or []),
        "proximity_distance": mr.get("proximity_distance", 200),
        "pattern_type": "Weighted" if any(w != 1 for w in weights) else "Basic",
        "_id": obj.get("id"),
        "_version": obj.get("version"),
        "_type": obj.get("type"),
    }


def diff_pattern(
    current: Optional[Dict[str, Any]], proposed: Dict[str, Any]
) -> PatternDiff:
    """生成字段级变更预览。current 为 None 表示新建。"""
    name = proposed.get("name", "(未命名)")
    if current is None:
        return PatternDiff(
            name=name,
            change=DIFF_ADDED,
            fields=[
                FieldDiff(f, DIFF_ADDED, None, proposed[f])
                for f in DIFF_FIELDS
                if proposed.get(f) not in (None, "", [], {})
            ],
        )

    fields: List[FieldDiff] = []
    for f in DIFF_FIELDS:
        # 提案里未出现的字段视为"不修改",而非"删除"。
        # 否则一个原样回填的 payload 会被报成有变更,人工确认时看到
        # 满屏假阳性,真正的改动反而被淹没。
        if f not in proposed:
            continue
        before, after = current.get(f), proposed.get(f)
        if before == after:
            continue
        if before in (None, "", [], {}):
            fields.append(FieldDiff(f, DIFF_ADDED, before, after))
        elif after in (None, "", [], {}):
            fields.append(FieldDiff(f, DIFF_REMOVED, before, after))
        else:
            fields.append(FieldDiff(f, DIFF_MODIFIED, before, after))

    return PatternDiff(
        name=name,
        change=DIFF_MODIFIED if fields else DIFF_UNCHANGED,
        fields=fields,
    )


# --- 客户端实现 ---------------------------------------------------------


class BaseScmClient:
    #: 子类必须如实声明数据来源。UI 依赖它区分真实配置与模拟数据 ——
    #: 把模拟数据当真实配置展示,会让客户据此做出错误的下发决定。
    source = "unknown"

    def list_data_patterns(self) -> List[Dict[str, Any]]:
        raise NotImplementedError

    def list_custom_patterns(self, limit: int = 500) -> List[Dict[str, Any]]:
        """只看自定义的。租户上千条预定义 pattern 会把真正关心的淹没。"""
        return self.list_data_patterns()

    def list_incidents(self, limit: int = 50) -> Dict[str, Any]:
        """DLP 检测事件(命中记录)。"""
        raise NotImplementedError

    def list_audit_logs(self, limit: int = 50) -> Dict[str, Any]:
        """SCM 侧的 DLP 配置变更审计日志。"""
        raise NotImplementedError

    def get_data_pattern(self, name: str) -> Optional[Dict[str, Any]]:
        for p in self.list_data_patterns():
            if p.get("name") == name:
                return p
        return None

    def push_data_pattern(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError

    def preview(self, payload: Dict[str, Any]) -> PatternDiff:
        """下发前的变更预览 —— 人工确认环节看到的就是这个。"""
        current = self.get_data_pattern(payload.get("name", ""))
        if current is not None and "matching_rules" in current:
            current = normalize_dlp_pattern(current)
        return diff_pattern(current, payload)


class MockScmClient(BaseScmClient):
    """内存/文件模拟,用于未拿到真实凭证前跑通全流程。

    行为刻意贴近真实:按 name 唯一,重复 push 表现为 modified 而非再次 added,
    名称校验与真实 SCM 一致。

    日志类接口返回**空集**而非编造的样例数据:一个看起来像真实告警的假事件
    会让客户据此判断规则效果,比没有数据危险得多。
    """

    source = "mock"

    def __init__(self, store_path: Optional[str] = None) -> None:
        self.store_path = store_path
        self._patterns: Dict[str, Dict[str, Any]] = {}
        self.pushed_log: List[Dict[str, Any]] = []
        if store_path:
            self._load()

    def _load(self) -> None:
        try:
            with open(self.store_path, "r", encoding="utf-8") as fh:
                self._patterns = {p["name"]: p for p in json.load(fh)}
        except (FileNotFoundError, json.JSONDecodeError, KeyError):
            self._patterns = {}

    def _save(self) -> None:
        if not self.store_path:
            return
        with open(self.store_path, "w", encoding="utf-8") as fh:
            json.dump(list(self._patterns.values()), fh, ensure_ascii=False, indent=2)

    def seed(self, patterns: List[Dict[str, Any]]) -> None:
        for p in patterns:
            self._patterns[p["name"]] = p
        self._save()

    def list_data_patterns(self) -> List[Dict[str, Any]]:
        return list(self._patterns.values())

    def push_data_pattern(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        name = payload.get("name")
        if not name:
            raise ScmError("data pattern 缺少 name")
        # Mock 必须和真实 SCM 一样拒绝非法名称。不校验的 Mock 会让
        # "中文名下发"这类必然失败的操作在测试里全绿,把问题留到生产。
        from core.scm_schema import validate_pattern_name

        problems = validate_pattern_name(name)
        if problems:
            raise ScmError(f"data pattern 名称不合法:{'; '.join(problems)}")
        # 保存 push 前快照以支持回滚
        self.pushed_log.append(
            {
                "at": time.time(),
                "name": name,
                "before": self._patterns.get(name),
                "after": payload,
            }
        )
        self._patterns[name] = payload
        self._save()
        return payload

    def list_incidents(self, limit: int = 50) -> Dict[str, Any]:
        return {
            "source": "mock", "available": False, "items": [],
            "reason": "Mock 模式不提供检测事件 —— 编造的告警会让人误判规则效果。"
                      "接入真实 SCM 后此处显示实际命中记录。",
        }

    def list_audit_logs(self, limit: int = 50) -> Dict[str, Any]:
        return {
            "source": "mock", "available": False, "items": [],
            "reason": "Mock 模式不提供 SCM 侧审计日志。"
                      "本机操作记录见『提案列表』页的审计日志。",
        }

    def rollback_last(self) -> Optional[Dict[str, Any]]:
        if not self.pushed_log:
            return None
        entry = self.pushed_log.pop()
        if entry["before"] is None:
            self._patterns.pop(entry["name"], None)
        else:
            self._patterns[entry["name"]] = entry["before"]
        self._save()
        return entry["before"]


class LiveScmClient(BaseScmClient):
    """Enterprise DLP 真实客户端。

    只读方法可直接使用;写入方法由上层的 approved 闸门守着。
    """

    source = "live"

    def __init__(self, auth: ScmAuth, base: str = DLP_API_BASE,
                 timeout: float = 30.0, **_ignored) -> None:
        self.auth = auth
        self.base = base
        self.timeout = timeout

    def _request(self, method: str, path: str,
                 body: Optional[Dict] = None) -> Tuple[int, Any]:
        url = self.base + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            url, data=data, method=method, headers=self.auth.headers()
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode(errors="replace")
            try:
                return exc.code, json.loads(raw)
            except json.JSONDecodeError:
                return exc.code, raw[:500]
        except urllib.error.URLError as exc:
            raise ScmError(f"连接 DLP API 失败:{exc.reason}") from exc

    def _paged(self, path: str, limit: int) -> List[Dict[str, Any]]:
        """按需翻页。租户上有上千个预定义 pattern,一次拉全既慢又没必要。"""
        out: List[Dict[str, Any]] = []
        page = 0
        while len(out) < limit:
            size = min(DEFAULT_PAGE_SIZE, limit - len(out))
            status, payload = self._request(
                "GET", f"{path}?page={page}&size={size}"
            )
            if status != 200:
                raise ScmError(f"读取 {path} 失败(HTTP {status}):{str(payload)[:200]}")
            if not isinstance(payload, dict):
                return out
            out.extend(payload.get("content") or [])
            if payload.get("last", True) or not payload.get("content"):
                break
            page += 1
        return out[:limit]

    # --- 只读 ---------------------------------------------------------

    def list_data_patterns(self, limit: int = 500) -> List[Dict[str, Any]]:
        return self._paged(DATA_PATTERNS_PATH, limit)

    def list_custom_patterns(
        self, limit: int = 500, include_deleted: bool = False
    ) -> List[Dict[str, Any]]:
        """只看自定义且未删除的。

        上千条预定义 pattern 会把真正关心的淹没;
        已归档对象(status=deleted)默认也排除,它们对配置决策没有意义。
        """
        out = [p for p in self.list_data_patterns(limit) if p.get("type") == "custom"]
        if not include_deleted:
            out = [p for p in out if p.get("status") != STATUS_DELETED]
        return out

    def list_data_profiles(self, limit: int = 200) -> List[Dict[str, Any]]:
        return self._paged(DATA_PROFILES_PATH, limit)

    def get_data_pattern(self, name: str) -> Optional[Dict[str, Any]]:
        """按名称查找**未删除**的 pattern。

        必须过滤 status:匹配到已归档对象会让 push 误走 PUT 去更新一个
        已删除的 pattern,而不是新建。
        """
        for p in self.list_data_patterns():
            if p.get("name") == name and p.get("status") != STATUS_DELETED:
                return p
        return None

    def list_incidents(self, limit: int = 50) -> Dict[str, Any]:
        try:
            status, payload = self._request(
                "GET", f"{INCIDENTS_PATH}?page=0&size={limit}")
        except ScmError as exc:
            return {"source": "live", "available": False, "items": [],
                    "reason": f"连接失败:{exc}"}
        if status == 200 and isinstance(payload, dict):
            return {"source": "live", "available": True,
                    "items": payload.get("content") or []}
        return {"source": "live", "available": False, "items": [],
                "reason": f"检测事件接口返回 HTTP {status}:{str(payload)[:180]}"}

    def list_audit_logs(self, limit: int = 50) -> Dict[str, Any]:
        """DLP 对象自带 audit_metadata,以此代替独立的审计日志接口。"""
        try:
            items = []
            for p in self.list_custom_patterns(limit, include_deleted=True):
                a = p.get("audit_metadata") or {}
                items.append({
                    "timestamp": a.get("updated_at") or a.get("created_at"),
                    "operation": f"v{p.get('version', '?')}",
                    "resource": p.get("name"),
                    "user": a.get("updated_by") or a.get("created_by"),
                })
            items.sort(key=lambda x: x["timestamp"] or 0, reverse=True)
            return {"source": "live", "available": True, "items": items[:limit]}
        except ScmError as exc:
            return {"source": "live", "available": False, "items": [],
                    "reason": str(exc)}

    # --- 写入(由上层 approved 闸门守护)-------------------------------

    def push_data_pattern(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """创建或更新 data pattern。

        payload 用的是本项目的中间格式,这里转成 DLP API 的实际结构。
        """
        name = payload.get("name")
        if not name:
            raise ScmError("data pattern 缺少 name")
        from core.scm_schema import validate_pattern_name

        problems = validate_pattern_name(name)
        if problems:
            raise ScmError(f"data pattern 名称不合法:{'; '.join(problems)}")

        regexes = payload.get("regexes") or [payload.get("regex")]
        body = build_pattern_payload(
            name=name,
            regexes=[r for r in regexes if r],
            proximity_keywords=payload.get("proximity_keywords"),
            description=payload.get("description", ""),
            proximity_distance=payload.get("proximity_distance", 200),
        )

        existing = self.get_data_pattern(name)
        if existing and existing.get("id"):
            status, resp = self._request(
                "PUT", f"{DATA_PATTERNS_PATH}/{existing['id']}", body)
        else:
            status, resp = self._request("POST", DATA_PATTERNS_PATH, body)
        if status not in (200, 201):
            raise ScmError(f"下发失败(HTTP {status}):{str(resp)[:300]}")
        return resp or body

    def delete_data_pattern(self, pattern_id: str) -> bool:
        """删除 data pattern。

        实测为**软删除**:对象被重命名为 <name>_archived_<时间戳>,
        status 置为 deleted,仍可通过列表接口查到。
        仍属破坏性操作,调用方必须先取得人工确认。
        """
        status, resp = self._request("DELETE", f"{DATA_PATTERNS_PATH}/{pattern_id}")
        if status not in (200, 202, 204):
            raise ScmError(f"删除失败(HTTP {status}):{str(resp)[:200]}")
        return True

    # --- 诊断 ---------------------------------------------------------

    def diagnose(self) -> Dict[str, Any]:
        report: Dict[str, Any] = {"auth": None, "endpoints": [], "conclusion": ""}
        try:
            self.auth.token()
            report["auth"] = "成功"
        except ScmError as exc:
            report["auth"] = f"失败:{exc}"
            report["conclusion"] = "认证未通过,先核对 client_id / client_secret / tsg_id。"
            return report

        for path, label in ((DATA_PATTERNS_PATH, "data patterns"),
                            (DATA_PROFILES_PATH, "data profiles"),
                            (INCIDENTS_PATH, "incidents")):
            try:
                status, payload = self._request("GET", f"{path}?page=0&size=1")
            except ScmError as exc:
                status, payload = -1, str(exc)
            total = payload.get("total_elements") if isinstance(payload, dict) else None
            report["endpoints"].append({
                "path": self.base + path, "status": status,
                "verdict": (f"可用,共 {total} 条" if status == 200
                            else f"不可用({label})"),
                "body": "" if status == 200 else str(payload)[:200],
            })

        ok = [e for e in report["endpoints"] if e["status"] == 200]
        report["authorized_control"] = []
        report["conclusion"] = (
            f"已连通 Enterprise DLP API,{len(ok)}/{len(report['endpoints'])} 个端点可用。"
            if ok else "所有 DLP 端点均不可用,请检查服务账号的 Enterprise DLP 访问权。"
        )
        return report
