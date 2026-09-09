# DLP Copilot

自然语言 DLP 需求 → SCM (Palo Alto Enterprise DLP) 可下发的 data pattern。

## 架构决策

**形态:后端服务为主体,MCP 与 Skill 是同一套 core 的两个额外出口。**

Skill 只在 Claude 宿主内生效,无法交付给客户浏览器访问;MCP 是 LLM 客户端协议,
把它当业务后端会导致 Web UI 要绕一圈 MCP client 才能调到自己的逻辑。因此:

```
core/    纯业务逻辑,不依赖任何协议     ← 唯一的事实来源
api/     FastAPI,给 Web UI            ← 客户用
mcp/     MCP server,薄封装 core       ← Claude / 自研 Agent 用
skill/   Claude Code Skill,调 MCP     ← 内部运维用
```

先做 core + api/web 交付客户;mcp 与 skill 后补,成本极低。
反过来先做 Skill,业务逻辑会长在 Markdown 提示词里,搬不动。

### 已确认的约束

- **单租户**。无需租户隔离与凭证托管,SCM 凭证走环境变量;审计日志 SQLite 即可。
- **强制人工确认**:`生成 → 校验 → 语料回归 → 预览 diff → 人工确认 → push`。
  不做全自动直推生产。push 前记录配置快照以支持回滚。

## 核心资产:SCM 正则方言校验器

`core/scm_dialect.py` —— 这是本项目真正的护城河,不是"生成"本身。

SCM 的正则引擎只支持 PCRE 的一个小子集,而 LLM 默认生成完整 PCRE。
实测 5 条 LLM 面对典型 DLP 需求的输出,**3 条会被 SCM 拒绝或静默失效**。

官方声明支持的全集(2026-09-07 抓取):

| 类别 | 支持的构造 |
|---|---|
| 元字符 | `.` `\` `\b` `\d` `\s` `\W` `\D` `\S` `[ ]` `^` `$` `\|` `( )` |
| 量词 | `*` `+` `?` `{n}` `{n,}` `{n,m}` |
| 内联标志 | `(?i)` `(?u)` |

除此之外一律视为未声明 —— 校验器采用白名单策略。

### 三个必须知道的方言陷阱

1. **`\W` 语义与 PCRE 相反**。官方文档将 `\W` 定义为
   *"Any word character (a-z, A-Z, 0-9)"*,而 PCRE 中 `\W` 是**非**单词字符。
   小写 `\w` 根本不在支持列表内 —— 这是 LLM 最高频的翻车点。
2. **默认大小写敏感**,必须显式写 `(?i)`。
3. **NFA + 回溯引擎**,官方明确说明会 backtrace 尝试其它分支,
   因此嵌套量词存在灾难性回溯风险,会拖垮检测性能甚至导致漏检。

### 结构性约束

- 每个 data pattern 最多 100 行表达式
- 加权表达式分数范围 -9999 ~ 9999
- proximity distance 1~1000(默认 200),且必须 ≥ 最长邻近关键词长度 + 1

### 交付物不只是正则

SCM data pattern 还需配 proximity keyword、confidence level、pattern type
(Basic / Weighted)。只给正则,客户配出来的规则误报率会失控。

## 快速开始

```bash
python3.11 -m venv .venv && .venv/bin/pip install pytest fastapi "uvicorn[standard]" httpx
.venv/bin/uvicorn api.main:app --port 8848
```

打开 http://localhost:8848 。**无需任何 API key 即可跑通全流程。**

```bash
.venv/bin/python -m pytest tests/ -q
```

## 当前状态

**阶段 B 已完成** —— 生成器 + Web UI + Mock SCM,不依赖任何外部凭证。

| 模块 | 文件 | 职责 |
|---|---|---|
| 方言校验器 | `core/scm_dialect.py` | SCM 正则方言白名单校验 + 确定性自动修复 |
| 模式库 | `core/pattern_library.py` | 14 条预置 PII/密钥模式,自带正负样例 |
| 样例归纳 | `core/inducer.py` | 从样例归纳正则,零 LLM |
| 语料回归 | `core/corpus.py` | 命中率/误报率 + 灾难性回溯守卫(子进程隔离) |
| 生成器 | `core/generator.py` | 编排三条路径,统一过闸门 |
| SCM 客户端 | `core/scm_client.py` | OAuth2 + 字段级 diff + Mock/Live 实现 |
| 状态机 | `api/store.py` | draft→validated→approved→pushed,含审计日志 |
| API + UI | `api/main.py`, `api/static/` | 五步流程界面 |

### 生成的三条路径(LLM 是可选兜底,不是默认)

1. **模式库匹配** —— 关键词命中预置模式。确定性,零依赖,覆盖标准 PII。
2. **样例归纳** —— 客户贴 3-5 个真实样例直接归纳。确定性,零依赖,覆盖自定义业务格式。
3. **LLM 兜底** —— provider 可插拔(本地 Ollama / Claude API),需显式注入。

前两条路径不需要任何 API key。无论走哪条,产物都过同一道闸:方言校验 + 语料回归。
LLM 的输出不比归纳结果享有更高信任。

## 安全设计

### 下发闸门在服务端,不在前端按钮

`store.require_approved()` 在数据库层强制校验状态。绕过前端直接打 API 同样被拒(HTTP 409)。
**修改提案内容会自动把状态退回 draft**,已有的人工确认随之失效 ——
否则"改内容不改状态"就能把未经确认的正则推上生产。

### 恶性正则不会拖垮服务

SCM 是 NFA 回溯引擎,`(a+)+b` 这类正则在几十字节输入上就是指数级回溯。
Python 的 `re` 在 C 层阻塞,**线程无法中断**,任何"先跑再看耗时"的写法都会永久挂死。
因此所有对不可信正则的匹配都在子进程内执行,由父进程硬超时 kill。

性能探测使用**恒定的病理种子**(前缀大量匹配、整体注定失败的输入)。
不能只用用户语料做种子:灾难性回溯只在匹配**失败**时爆发,
而用户提供的正样本通常能匹配成功,会把 `(a+)+b` 测成 "linear" —— 致命的安全假象。

## 凭证管理

所有凭证只从环境变量或 `.env` 读取(`.gitignore` 已覆盖,权限 600),**绝不写入代码**。
`/api/status` 只报告是否已配置,不回显任何密钥。

```bash
cp .env.example .env   # 然后填入自己的凭证
```

缺任何一项都不影响系统运行 —— 模式库与样例归纳两条路径本就不需要凭证。

## 对接结论(2026-09-09 已打通)

**Enterprise DLP 有独立的 API 域名**,与 SCM 配置 API 完全不同:

```
https://api.dlp.paloaltonetworks.com/v2/api/data-patterns
https://api.dlp.paloaltonetworks.com/v2/api/data-profiles
https://api.dlp.paloaltonetworks.com/v2/api/incidents
```

认证复用同一套 SASE OAuth2 token,**superuser 角色即可,无需额外授权**。

### 走过的弯路(留作教训)

| 尝试 | 结果 | 当时的错误结论 |
|---|---|---|
| `/sse/config/v1/data-patterns` | 403 | ~~路径正确、租户缺订阅~~ |
| 对照探针(编造路径)也 403 | — | ~~service account 缺 DLP 授权~~ |
| `/config/security/v1/data-objects`(scm-go SDK) | 500 | 资源名对了,但那是 Prisma Access 的配置 API |
| `/config/objects/v1/*`、`/config/network/v1/*` | 全 500 | 该租户没有配置服务实例 |
| `api.dlp.paloaltonetworks.com/v2/api/data-patterns` | **200** | ✅ |

**403 从来不是权限问题,只是网关不认识那条路由。** 授权一直是够的。
教训:在多次修正诊断结论之前,先确认自己找的是不是同一个服务的 API。

### 真实 payload 结构(取自租户实际对象)

```json
{
  "name": "employee-id",
  "description": "内部工号",
  "type": "custom",
  "detection_config": {"technique": "regex"},
  "matching_rules": {
    "delimiter": ";",
    "proximity_distance": 200,
    "proximity_keywords": ["工号", "employee"],
    "regexes": [{"regex": "(?i)EMP\\d{5}", "weight": 1}],
    "metadata_criteria": null
  }
}
```

注意正则嵌在 `matching_rules.regexes[]` 中,`normalize_dlp_pattern()` 负责拍平 ——
不做这层转换,diff 会把"修改"错报成"新建"。
UI 上的 Basic/Weighted 之分,在 API 层就是 weight 是否全为 1。

**实证修正:正则中可以使用中文。** 已在真实租户上验证,中文分支能正常匹配。

### 测试绝不能触碰真实租户

`tests/conftest.py` 在任何测试运行前强制 `SCM_LIVE=false` 并抽掉凭证。
起因是真实事故:开启 live 后跑全量测试,push 用例把 3 条垃圾 pattern
写进了客户生产租户。清理见 `scripts/cleanup_test_patterns.py`。

## SCM DLP 配置模型(来自 UI 截图,公开文档未覆盖)

```
Data Pattern ──被引用──> Data Profile ──被引用──> DLP Rule
(正则+邻近词)          (组合+阈值+范围)        (动作)
```

**单独创建 Data Pattern 不产生任何检测效果**,必须被某个 Data Profile 引用才生效。
只推 pattern 就以为规则上线,是这套系统最容易犯的错。

| 层 | 字段 |
|---|---|
| Data Pattern | 名称、描述、Basic/Weighted、多行正则(每行一条)、Proximity Keywords |
| Data Profile | 名称、Local Detection、Primary/Secondary Rule(AND/OR)、每个 pattern 的 **occurrence + confidence**、Match Scope(Content / File Name / Metadata / URL) |
| DLP Rule | 引用 profile + 动作 |

注意 **occurrence 与 confidence 属于 Profile 层**,不属于 Pattern —— 同一条 pattern
可以在不同 profile 里用不同阈值。第一版把 confidence 放在 pattern 层,是错的。

### 名称限制(极易踩坑)

UI 原文:*"You can use letters, numbers, underscores, hyphens, periods, spaces,
and '_archived_' is not allowed."*

**中文名称会被 SCM 拒绝**,而本项目模式库 14 条里有 13 条是中文展示名。
因此展示名与下发名分离:`Proposal.scm_name` 才是下发到 SCM 的标识,
由 `derive_scm_name()` 从 pattern id 或清洗展示名得到(如 `中国居民身份证号` → `cn_id_card`)。
`MockScmClient` 同样执行这条校验 —— 不校验的 Mock 会让必然失败的操作在测试里全绿。

### 拿到 DLP 授权后如何切换

```bash
SCM_LIVE=true                                    # 默认 false,必须显式开启
SCM_DATA_PATTERN_PATH=/sse/config/v1/data-patterns   # 授权后需实测确认
SCM_REGION=americas
```

## LLM 兜底路径(可选)

已接入 AWS Bedrock,实测模型 `moonshotai.kimi-k2.5` @ us-west-2。

两个关键设计:

1. **方言规格写进 system prompt**。模型不知道 SCM 只支持 PCRE 子集,不说清楚必然违规。
   实测对比:未加约束时"检测 Bearer 令牌"得到 `(?<=Bearer )[A-Za-z0-9._-]+`(后顾断言,
   会被 SCM 拒绝);加约束后模型自行改用完整匹配加分组,一次通过。
2. **校验失败带着错误重试**。validator 的错误码和修复建议直接喂回模型,
   一到两轮收敛;能确定性自动修复的(如 `\w`)则不浪费模型调用。

provider 通过 `generate_detailed()` 返回结构化结果(正则 + 规则名 + 邻近关键词)。
只实现 `Callable[[str], str]` 的 provider 同样兼容,但会丢失邻近关键词 ——
缺邻近关键词的规则上生产会被误报淹没,系统会就此告警。

## 旧版阶段 A 说明(凭证获取步骤)

拿到 service account 凭证后:

1. **创建 Service Account** —— SCM → Settings → Identity & Access → Add → Service Account。
   Client Secret **只显示一次**,请 Download CSV 存好。
2. **TSG ID** 藏在服务账号显示名里:`<名称>@<tsg_id>.iam.panserviceaccount`。
3. **分配角色**。建议先用只读角色联调 diff 预览,确认无误后再升读写。
4. **验证凭证**:

```bash
curl -X POST https://auth.apps.paloaltonetworks.com/oauth2/access_token \
  -u "<client_id>:<client_secret>" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&scope=tsg_id:<tsg_id>"
```

5. **探测 data pattern 端点**。截至 2026-09-07,公开文档只能确认 Enterprise DLP 的
   **incident** API,data pattern 的**配置端点路径无法从公开文档核实**。
   代码中不臆造该路径,改用 `LiveScmClient.discover_endpoint()` 实测:

```python
from core.scm_client import ScmAuth, ScmCredentials, LiveScmClient
auth = ScmAuth(ScmCredentials(client_id=..., client_secret=..., tsg_id=..., region="americas"))
print(LiveScmClient(auth).discover_endpoint())   # 找出返回 200 的路径
```

6. 把探测到的路径填入 `LiveScmClient(auth, data_pattern_path=...)`,
   在 `api/main.py` 中替换 `MockScmClient`。**上层代码无需改动。**

另需确认租户的数据驻留区域(`x-panw-region`:americas / europe / jp / sg / au / ca / de / in / uk)。
access token 有效期仅 15 分钟,`ScmAuth` 已实现自动续期。

## 参考

- [Configure Regular Expressions](https://docs.paloaltonetworks.com/enterprise-dlp/administration/configure-enterprise-dlp/create-an-enterprise-dlp-data-pattern/configure-regular-expressions)
- [Create a Custom Data Pattern](https://docs.paloaltonetworks.com/enterprise-dlp/administration/configure-enterprise-dlp/create-an-enterprise-dlp-data-pattern/create-a-custom-data-pattern)
