"""DLP Copilot Web API。

流程与 core 的分层一致:生成 → 校验 → 语料回归 → 预览 diff → 人工确认 → push。
下发端点不接受任何"跳过确认"的参数 —— 闸门在 store 层,不在这里。
"""

from __future__ import annotations

import hmac
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from api import auth  # noqa: E402
from api.store import (  # noqa: E402
    STATUS_APPROVED, STATUS_PUSHED, STATUS_VALIDATED,
    Proposal, Store, StoreError,
)
from core import pattern_library  # noqa: E402
from core.config import get_settings  # noqa: E402
from core.corpus import evaluate, scan_text  # noqa: E402
from core.generator import generate  # noqa: E402
from core.inducer import induce  # noqa: E402
from core.pattern_naming import display_name, generated_scm_name  # noqa: E402
from core.scm_client import (  # noqa: E402
    LiveScmClient, MockScmClient, ScmAuth, ScmCredentials, ScmError,
)
from core.scm_dialect import autofix, validate_regex  # noqa: E402
from core.scm_schema import validate_pattern_name  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="DLP Copilot", version="0.1.0")

settings = get_settings()
store = Store(os.environ.get("DLP_COPILOT_DB", "dlp_copilot.db"))

# SCM 客户端:默认 Mock。设 SCM_LIVE=true 且凭证齐备时切到真实租户。
# 注意该切换会让 push 写入真实生产配置,因此默认关闭,必须显式开启。
if settings.scm_live and settings.scm_configured:
    scm = LiveScmClient(
        ScmAuth(ScmCredentials(
            client_id=settings.scm_client_id,
            client_secret=settings.scm_client_secret,
            tsg_id=settings.scm_tsg_id,
            region=settings.scm_region or None,
        )),
        data_pattern_path=settings.scm_data_pattern_path or None,
    )
else:
    scm = MockScmClient(os.environ.get("DLP_COPILOT_SCM_STORE", "scm_mock_store.json"))

# LLM 兜底 provider。未配置凭证时为 None —— 前两条路径照常工作。
def _build_llm():
    if not settings.llm_configured:
        return None
    try:
        if settings.llm_provider == "portkey":
            from core.llm_portkey import PortkeyProvider

            return PortkeyProvider(
                api_key=settings.portkey_api_key,
                model_id=settings.portkey_model,
                base_url=settings.portkey_base_url,
                virtual_key=settings.portkey_virtual_key,
            )
        from core.llm_bedrock import BedrockProvider

        return BedrockProvider(
            model_id=settings.bedrock_model_id, region=settings.aws_region
        )
    except Exception:
        return None


llm_provider = _build_llm()


# --- 登录鉴权 -----------------------------------------------------------
# 除登录页与登录接口外,所有路径(含 /docs、/openapi.json、/static)都要求会话。
# 白名单而非黑名单:以后新加的端点默认受保护,忘了登记也不会裸奔。

auth_source = auth.ConfigSource(os.environ.get("DLP_COPILOT_ENV_FILE", ".env"))
login_throttle = auth.LoginThrottle()
PUBLIC_PATHS = {"/login", "/api/auth/login", "/api/auth/logout"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _security_headers(resp: Response, path: str, https: bool = False) -> Response:
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if path.startswith("/api/") or path in ("/", "/login"):
        resp.headers.setdefault("Cache-Control", "no-store")
    if https:
        # 不带 includeSubDomains:同一域名下的其他子域名不归这个应用管
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return resp


@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path

    # 经 Cloudflare 进来却是明文 http:先跳 https,否则登录密码会在公网上明文传输。
    # 只认带 cf-ray 的请求 —— 本机直连 http://127.0.0.1 调试不受影响。
    via_cloudflare = "cf-ray" in request.headers
    if via_cloudflare and request.url.scheme == "http":
        return RedirectResponse(str(request.url.replace(scheme="https")), 308)

    https = request.url.scheme == "https"

    # 跨站写请求一律拒绝。SameSite=Strict 已挡住绝大多数,这里再按 Origin 兜一层。
    origin = request.headers.get("origin")
    if request.method not in _SAFE_METHODS and origin and \
            urlsplit(origin).netloc != request.headers.get("host", ""):
        return _security_headers(JSONResponse({"detail": "跨站请求被拒绝"}, 403), path, https)

    session = auth.read_session(request.cookies.get(auth.COOKIE_NAME, ""), auth_source.get())
    request.state.user = session["u"] if session else ""

    if session or path in PUBLIC_PATHS:
        return _security_headers(await call_next(request), path, https)
    if path.startswith("/api/") or request.method not in _SAFE_METHODS:
        return _security_headers(JSONResponse({"detail": "未登录或会话已过期"}, 401), path, https)
    target = path + (f"?{request.url.query}" if request.url.query else "")
    return _security_headers(RedirectResponse(f"/login?next={quote(target)}", 303), path, https)


class LoginReq(BaseModel):
    username: str = ""
    password: str = ""


@app.post("/api/auth/login")
def api_login(req: LoginReq, request: Request):
    cfg = auth_source.get()
    if not cfg.configured:
        raise HTTPException(503, "服务端尚未设置登录凭证,请在服务器上运行 scripts/set_password.py")

    ip = auth.client_ip(request.headers, request.client.host if request.client else "")
    wait = login_throttle.retry_after(ip)
    if wait > 0:
        raise HTTPException(429, f"失败次数过多,请 {int(wait // 60) + 1} 分钟后再试")

    # 用户名错也照样算一次 scrypt,响应时间不泄露用户名是否正确
    pw_ok = auth.verify_password(req.password, cfg.password_hash)
    user_ok = hmac.compare_digest(req.username.encode(), cfg.username.encode())
    if not (pw_ok and user_ok):
        login_throttle.fail(ip)
        raise HTTPException(401, "用户名或密码错误")

    login_throttle.succeed(ip)
    token, exp = auth.make_session(cfg)
    resp = JSONResponse({"user": cfg.username, "expires_at": exp})
    resp.set_cookie(
        auth.COOKIE_NAME, token, max_age=int(exp - time.time()), path="/",
        httponly=True, samesite="strict",
        # 经 cloudflared 进来时 uvicorn 已按 X-Forwarded-Proto 把 scheme 还原为 https
        secure=request.url.scheme == "https",
    )
    return resp


@app.post("/api/auth/logout")
def api_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(auth.COOKIE_NAME, path="/")
    return resp


@app.get("/api/auth/me")
def api_me(request: Request):
    return {"user": request.state.user}


@app.get("/login")
def login_page(request: Request):
    if request.state.user:
        return RedirectResponse(auth.safe_next(request.query_params.get("next")), 303)
    return FileResponse(str(STATIC_DIR / "login.html"))


# --- 请求模型 -----------------------------------------------------------

class GenerateReq(BaseModel):
    requirement: str = ""
    samples: List[str] = Field(default_factory=list)


class RegexReq(BaseModel):
    regex: str


class TestReq(BaseModel):
    regex: str
    positives: List[str] = Field(default_factory=list)
    negatives: List[str] = Field(default_factory=list)


class ScanReq(BaseModel):
    regex: str
    text: str


class ProposalReq(BaseModel):
    name: str
    scm_name: str = ""
    regex: str
    requirement: str = ""
    description: str = ""
    category: str = ""
    source: str = ""
    proximity_keywords: List[str] = Field(default_factory=list)
    proximity_distance: int = 200


class UpdateReq(BaseModel):
    name: Optional[str] = None
    scm_name: Optional[str] = None
    regex: Optional[str] = None
    description: Optional[str] = None
    proximity_keywords: Optional[List[str]] = None
    proximity_distance: Optional[int] = None


class ApproveReq(BaseModel):
    actor: str = ""
    note: str = ""


# --- 序列化 -------------------------------------------------------------

def _validation_json(v) -> Dict[str, Any]:
    return {
        "ok": v.ok,
        "findings": [
            {
                "severity": f.severity, "code": f.code, "message": f.message,
                "position": f.position, "snippet": f.snippet,
                "suggestion": f.suggestion,
            }
            for f in v.findings
        ],
    }


def _corpus_json(c) -> Optional[Dict[str, Any]]:
    if c is None:
        return None
    return {
        "recall": c.recall,
        "false_positive_rate": c.false_positive_rate,
        "precision": c.precision,
        "total_positive": c.total_positive,
        "matched_positive": c.matched_positive,
        "total_negative": c.total_negative,
        "false_positives": c.false_positives,
        "missed": c.missed,
        "false_matched": c.false_matched,
        "ready_for_production": c.ready_for_production,
        "summary": c.summary(),
        "error": c.error,
        "perf": None if not c.perf else {
            "scaling": c.perf.scaling, "safe": c.perf.safe,
            "worst_ms": c.perf.worst_ms, "detail": c.perf.detail,
        },
    }


def _candidate_json(c) -> Dict[str, Any]:
    return {
        "source": c.source, "source_label": c.source_label, "name": c.name,
        "regex": c.regex, "score": c.score, "rationale": c.rationale,
        "description": c.description, "category": c.category,
        "proximity_keywords": c.proximity_keywords,
        "proximity_distance": c.proximity_distance,
        "pattern_id": c.pattern_id, "scm_name": c.scm_name,
        "status": c.status, "blocked": c.blocked,
        "notes": c.notes,
        "validation": _validation_json(c.validation) if c.validation else None,
        "corpus": _corpus_json(c.corpus),
    }


# --- 生成与校验 ---------------------------------------------------------

@app.post("/api/generate")
def api_generate(req: GenerateReq):
    """自然语言需求 → 候选。无需任何 API key。"""
    r = generate(req.requirement, samples=req.samples, llm=llm_provider)
    return {
        "requirement": r.requirement,
        "candidates": [_candidate_json(c) for c in r.candidates],
        "notes": r.notes,
    }


@app.post("/api/induce")
def api_induce(req: GenerateReq):
    """仅做样例归纳。"""
    r = induce(req.samples)
    return {
        "regex": r.regex, "confidence": r.confidence, "notes": r.notes,
        "branches": r.branches, "uncovered": r.uncovered,
        "validation": _validation_json(validate_regex(r.regex)) if r.regex else None,
    }


@app.post("/api/validate")
def api_validate(req: RegexReq):
    """SCM 方言校验 + 确定性自动修复建议。"""
    v = validate_regex(req.regex)
    fixed, notes = autofix(req.regex)
    return {
        "validation": _validation_json(v),
        "autofix": None if fixed == req.regex else {
            "regex": fixed, "notes": notes,
            "validation": _validation_json(validate_regex(fixed)),
        },
    }


@app.post("/api/test")
def api_test(req: TestReq):
    """语料回归 + 性能守卫。子进程隔离,恶性正则不会拖垮服务。"""
    return _corpus_json(evaluate(req.regex, req.positives, req.negatives))


@app.post("/api/scan")
def api_scan(req: ScanReq):
    """在文本中标出全部匹配,供 UI 高亮。"""
    return {
        "matches": [
            {"start": m.start, "end": m.end, "text": m.text}
            for m in scan_text(req.regex, req.text)
        ]
    }


@app.get("/api/library")
def api_library():
    return {
        "patterns": [
            {
                "id": p.id, "name": p.name, "category": p.category,
                "regex": p.regex, "description": p.description,
                "keywords": p.keywords,
                "proximity_keywords": p.proximity_keywords,
                "positive_samples": p.positive_samples,
                "negative_samples": p.negative_samples,
                "needs_verification": p.needs_verification, "notes": p.notes,
            }
            for p in pattern_library.all_patterns()
        ],
        "categories": pattern_library.categories(),
    }


# --- 提案流程 -----------------------------------------------------------

@app.post("/api/proposals")
def api_create_proposal(req: ProposalReq):
    fields = req.model_dump()
    fields["name"] = req.name.strip() or display_name(requirement=req.requirement)
    fields["scm_name"] = req.scm_name.strip() or generated_scm_name(fields["name"], req.regex)
    problems = validate_pattern_name(fields["scm_name"])
    if problems:
        raise HTTPException(422, "SCM Pattern 名称无效:" + "; ".join(problems))
    p = store.create(Proposal(**fields))
    return p.to_dict()


@app.get("/api/proposals")
def api_list_proposals(status: Optional[str] = None):
    return {"proposals": [p.to_dict() for p in store.list(status)]}


@app.get("/api/proposals/{pid}")
def api_get_proposal(pid: int):
    p = store.get(pid)
    if not p:
        raise HTTPException(404, "提案不存在")
    return p.to_dict()


@app.patch("/api/proposals/{pid}")
def api_update_proposal(pid: int, req: UpdateReq):
    fields = {k: v for k, v in req.model_dump().items() if v is not None}
    if not fields:
        raise HTTPException(400, "没有要修改的字段")
    if "name" in fields:
        fields["name"] = fields["name"].strip()
        if not fields["name"]:
            raise HTTPException(422, "规则展示名称不能为空")
    if "scm_name" in fields:
        fields["scm_name"] = fields["scm_name"].strip()
        problems = validate_pattern_name(fields["scm_name"])
        if problems:
            raise HTTPException(422, "SCM Pattern 名称无效:" + "; ".join(problems))
        current = store.get(pid)
        # 已下发过的提案改名会在 SCM 新建一个 Pattern,旧的仍留在租户里。
        if current and fields["scm_name"] != current.to_scm_payload()["name"] and any(
            e.get("action") == "transition:pushed" for e in store.audit_log(pid)
        ):
            raise HTTPException(409, "该提案已下发到 SCM,不能修改 SCM Pattern 名称;如需改名请新建提案")
    try:
        return store.update_fields(pid, **fields).to_dict()
    except StoreError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/proposals/{pid}/validate")
def api_validate_proposal(pid: int):
    """校验并推进到 validated。方言不过或有性能风险则拒绝推进。"""
    p = store.get(pid)
    if not p:
        raise HTTPException(404, "提案不存在")

    v = validate_regex(p.regex)
    corpus = evaluate(p.regex, [], [], check_perf=True)
    blocked = (not v.ok) or (corpus.perf and not corpus.perf.safe)

    if blocked:
        store.log(pid, "validate:rejected", detail={
            "errors": [f.code for f in v.errors],
            "perf": corpus.perf.scaling if corpus.perf else None,
        })
        return {
            "advanced": False, "status": p.status,
            "validation": _validation_json(v), "corpus": _corpus_json(corpus),
        }

    try:
        p = store.transition(pid, STATUS_VALIDATED)
    except StoreError as exc:
        raise HTTPException(400, str(exc))
    return {
        "advanced": True, "status": p.status,
        "validation": _validation_json(v), "corpus": _corpus_json(corpus),
    }


@app.get("/api/proposals/{pid}/preview")
def api_preview(pid: int):
    """下发前的 diff 预览 —— 人工确认看的就是这个。"""
    p = store.get(pid)
    if not p:
        raise HTTPException(404, "提案不存在")
    d = scm.preview(p.to_scm_payload())
    return {
        "change": d.change, "name": d.name, "has_changes": d.has_changes,
        "rendered": d.render(),
        "fields": [
            {"field": f.field, "change": f.change, "before": f.before, "after": f.after}
            for f in d.fields
        ],
    }


@app.get("/api/proposals/{pid}/manual-steps")
def api_manual_steps(pid: int):
    """把提案渲染成 SCM UI 的照抄清单。

    API 授权未打通时的可用路径:难的部分(正则、邻近词、阈值)系统已经算好,
    剩下只是敲进界面。不必等权限就能用起来。
    """
    p = store.get(pid)
    if not p:
        raise HTTPException(404, "提案不存在")
    from core.manual_steps import build_steps

    return build_steps(
        display_name=p.name, regex=p.regex,
        proximity_keywords=p.proximity_keywords,
        description=p.description, scm_name=p.scm_name,
    )


@app.post("/api/proposals/{pid}/approve")
def api_approve(pid: int, req: ApproveReq, request: Request):
    """人工确认。这一步只能由人触发,不会被任何自动流程代劳。

    审计里的确认人取自登录会话,不信任请求体里的 actor —— 否则谁都能冒名确认。
    """
    try:
        p = store.transition(
            pid, STATUS_APPROVED, actor=request.state.user,
            detail={"note": req.note},
        )
    except StoreError as exc:
        raise HTTPException(400, str(exc))
    return p.to_dict()


@app.post("/api/proposals/{pid}/push")
def api_push(pid: int):
    """下发到 SCM。store.require_approved 是硬闸门,绕过前端也过不去。"""
    try:
        p = store.require_approved(pid)
    except StoreError as exc:
        raise HTTPException(409, str(exc))

    try:
        result = scm.push_data_pattern(p.to_scm_payload())
    except ScmError as exc:
        store.log(pid, "push:failed", detail={"error": str(exc)})
        raise HTTPException(502, f"下发失败:{exc}")

    store.transition(pid, STATUS_PUSHED, detail={"payload": result})
    return {"pushed": True, "proposal": store.get(pid).to_dict(), "result": result}


@app.get("/api/scm/patterns")
def api_scm_patterns(all: bool = False, limit: int = 500):
    """SCM 上现有的 data pattern。

    source 字段必须随数据一起返回:mock 数据与真实租户配置长得一样,
    不标来源就可能让人据此做出错误的下发判断。
    """
    try:
        # 默认只拉自定义 pattern:租户上有上千条预定义的,全量拉取要好几秒,
        # 而客户关心的只是自己建的那几条。
        patterns = (scm.list_data_patterns(limit) if all
                    else scm.list_custom_patterns(limit))
        error = None
    except ScmError as exc:
        patterns, error = [], str(exc)
    except TypeError:
        patterns, error = scm.list_data_patterns(), None

    # 真实 DLP 对象把正则嵌在 matching_rules 里,前端读的是扁平字段。
    # 在这里统一拍平,前端就不必关心数据来自 Mock 还是真实 API。
    from core.scm_client import normalize_dlp_pattern

    patterns = [
        {**(normalize_dlp_pattern(p) or {}), "raw_type": p.get("type"),
         "version": p.get("version")}
        if isinstance(p, dict) and "matching_rules" in p else p
        for p in patterns
    ]
    return {
        "source": getattr(scm, "source", "unknown"),
        "live": getattr(scm, "source", "") == "live",
        "tsg_id": settings.scm_tsg_id if settings.scm_configured else "",
        "patterns": patterns,
        "showing": "all" if all else "custom",
        "error": error,
        "fetched_at": time.time(),
    }


@app.get("/api/scm/incidents")
def api_scm_incidents(limit: int = 50):
    """DLP 检测事件(规则实际命中记录)。"""
    return {**scm.list_incidents(limit), "fetched_at": time.time()}


@app.get("/api/scm/audit-logs")
def api_scm_audit_logs(limit: int = 50):
    """SCM 侧的 DLP 配置变更审计日志(区别于本机操作日志)。"""
    return {**scm.list_audit_logs(limit), "fetched_at": time.time()}


@app.get("/api/status")
def api_status():
    """系统能力状态。只报告是否配置,绝不回显任何密钥。"""
    s = settings.redacted()
    s["paths"] = {
        "library": {"available": True, "needs_credentials": False},
        "induced": {"available": True, "needs_credentials": False},
        "llm": {"available": llm_provider is not None, "needs_credentials": True},
    }
    return s


@app.get("/api/scm/diagnose")
def api_scm_diagnose():
    """SCM 接入诊断:区分认证、权限、订阅三类问题。只读操作。"""
    if not settings.scm_configured:
        return {"configured": False, "conclusion": "未配置 SCM 凭证,当前为 Mock 模式。"}
    try:
        client = LiveScmClient(ScmAuth(ScmCredentials(
            client_id=settings.scm_client_id,
            client_secret=settings.scm_client_secret,
            tsg_id=settings.scm_tsg_id,
            region=settings.scm_region or None,
        )))
        return {"configured": True, **client.diagnose()}
    except ScmError as exc:
        return {"configured": True, "auth": f"失败:{exc}", "endpoints": [],
                "conclusion": str(exc)}


@app.get("/api/audit")
def api_audit(proposal_id: Optional[int] = None):
    return {"entries": store.audit_log(proposal_id)}


# --- 静态页面 -----------------------------------------------------------

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def index():
    f = STATIC_DIR / "index.html"
    if not f.is_file():
        raise HTTPException(404, "前端未构建")
    return FileResponse(str(f))
