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
  不做全自动直推生产。每一次状态迁移与下发结果都写入审计日志。
- **单用户公网访问**。通过 Cloudflare Tunnel 发布,应用自带登录,见[发布到公网](#发布到公网cloudflare-tunnel)。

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
.venv/bin/python scripts/set_password.py        # 设置登录用户名和密码(交互式,必须在终端里运行)
.venv/bin/uvicorn api.main:app --host 127.0.0.1 --port 8848
```

打开 http://127.0.0.1:8848 并登录。**不需要任何 API key 就能跑通全流程**(默认 Mock SCM)。

> 所有页面都要求登录,本机访问也不例外。没运行 `set_password.py` 之前,服务会拒绝一切登录。

需要 LLM 兜底路径时,在 Portkey 配置 OpenRouter 集成并填写网关凭证,无需额外 Python 依赖。
仅选择旧的 Bedrock 直连方式时需要安装 `boto3`。运行测试:

```bash
.venv/bin/python -m pytest tests/ -q     # 隔离真实 SCM 与模型凭证
```

## 当前状态

- 已对接真实租户的 Enterprise DLP API,可以读取现有 pattern、预览 diff、下发 data pattern
- 已通过 Cloudflare Tunnel 发布到公网,单用户登录
- MCP server 与 Skill 两个出口尚未开发

Web 界面有四个页签:**新建规则**(五步流程)、**提案列表**、**SCM 现状**(租户里已有的 pattern,
标明数据来自真实租户还是本地 Mock)、**DLP 日志**(检测事件、SCM 审计日志、本机操作日志)。
API 不通时,可以把提案生成一份照着 SCM 界面填写的手动配置清单。

| 模块 | 文件 | 职责 |
|---|---|---|
| 方言校验器 | `core/scm_dialect.py` | SCM 正则方言白名单校验 + 确定性自动修复 |
| 模式库 | `core/pattern_library.py` | 14 条预置 PII/密钥模式,自带正负样例 |
| 样例归纳 | `core/inducer.py` | 从样例归纳正则,零 LLM |
| 语料回归 | `core/corpus.py` | 命中率/误报率 + 灾难性回溯守卫(子进程隔离) |
| 生成器 | `core/generator.py` | 编排三条路径,统一过闸门 |
| LLM provider | `core/llm_portkey.py`, `core/llm_bedrock.py` | Portkey/AIRS → OpenRouter,复用方言提示词与校验修复 |
| SCM 客户端 | `core/scm_client.py` | OAuth2 自动续期 + 字段级 diff + Mock/Live 实现 |
| SCM 对象模型 | `core/scm_schema.py` | 名称校验、下发名推导、Data Profile 表达式 |
| 手动配置清单 | `core/manual_steps.py` | 按 SCM 界面字段顺序渲染照抄清单 |
| 状态机 | `api/store.py` | draft→validated→approved→pushed,含审计日志与 SQLite 迁移 |
| 登录鉴权 | `api/auth.py` | scrypt 密码哈希、签名会话、爆破限速 |
| API + UI | `api/main.py`, `api/static/` | 五步流程界面 + 登录页 |

### 生成的三条路径(LLM 是可选兜底,不是默认)

1. **模式库匹配** —— 关键词命中预置模式。确定性,零依赖,覆盖标准 PII。
2. **样例归纳** —— 客户贴 3-5 个真实样例直接归纳。确定性,零依赖,覆盖自定义业务格式。
3. **LLM 兜底** —— 经 Portkey/AIRS 调用 OpenRouter Qwen3 Coder Next;未配置网关凭证时这条路径自动关闭。

前两条路径不需要任何 API key。无论走哪条,产物都过同一道闸:方言校验 + 语料回归。
LLM 的输出不比归纳结果享有更高信任。

候选同时自动填写**规则展示名称**(可中文)和 **SCM Pattern 名称**(ASCII),可在保存前修改。
样例归纳和模型漏返名称时使用需求摘要命名;模型还会给出对应的英文 SCM 名称。
自定义候选的 SCM 名称附带稳定的内容摘要,减少不同正则复用通用名称而误更新的问题;
模式库仍使用固定 ID。预览中的名称就是实际下发名,同名会更新已有 Pattern,需在确认前核对。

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

### 公网访问:单用户登录,失败即关闭

页面背后是能写生产租户的 SCM 凭证,因此鉴权(`api/auth.py`)按"默认拒绝"设计:

- **路径白名单**。只有登录页、登录和退出接口是公开的,`/docs`、`/openapi.json`、`/static` 都需要登录。
  新加的端点默认受保护。`tests/test_auth.py` 会遍历全部路由逐一验证,漏保护一个就会报错。
- **凭证缺失即拒绝**。用户名、密码哈希、会话密钥任一缺失(或会话密钥短于 32 字符)时,登录接口返回 503,而不是放行。
- **密码只存 scrypt 哈希**,通过 `scripts/set_password.py` 在终端用 getpass 输入,明文不落盘、不进 shell 历史。
  `.env` 按修改时间热加载,改完立即生效。
- **会话**是 HMAC 签名的 HttpOnly cookie(SameSite=Strict,HTTPS 下带 Secure),默认 12 小时过期。
  会话里带有密码哈希的指纹,**改密码会让所有旧会话失效**。
- **爆破限速**:同一 IP 15 分钟内失败 5 次即锁定;另设全局上限(1 小时 30 次),防分布式爆破。
  用户名错和密码错返回同样的提示,且都会完整计算一次 scrypt,响应时间不泄露哪一项错。
- **跨站防护**:写请求的 `Origin` 与 `Host` 不一致时一律 403,登录接口也不例外(防登录 CSRF)。
- **传输安全**:经 Cloudflare 进来的明文 http 请求会被 308 跳转到 https,HTTPS 响应带 HSTS;
  另加 `X-Frame-Options: DENY` 等安全响应头。
- **审计可信**:人工确认记录里的确认人取自登录会话,不采信请求体里的 `actor` 字段。

## 凭证管理

所有凭证只从环境变量或 `.env` 读取(`.gitignore` 已覆盖,权限 600),**绝不写入代码**。
`/api/status` 只报告是否已配置,不回显任何密钥。

```bash
cp .env.example .env   # 然后填入自己的凭证
```

缺任何一项都不影响系统运行 —— 模式库与样例归纳两条路径本就不需要凭证。
唯一的例外是登录凭证(`APP_*`),缺了就无法登录。它们不要手填,用 `scripts/set_password.py` 生成。

## 发布到公网(Cloudflare Tunnel)

应用只监听 `127.0.0.1`,由 `cloudflared` 从本机主动连到 Cloudflare,不需要公网 IP,也不用开放入站端口。
前提:域名已托管在 Cloudflare,本机已执行过 `cloudflared tunnel login`。

**1. 让应用常驻**(macOS launchd,`~/Library/LaunchAgents/<label>.plist`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key>             <string>local.dlp-copilot</string>
  <key>WorkingDirectory</key>  <string>/path/to/dlp-copilot</string>
  <key>ProgramArguments</key>
  <array>
    <string>/path/to/dlp-copilot/.venv/bin/uvicorn</string>
    <string>api.main:app</string>
    <string>--host</string> <string>127.0.0.1</string>
    <string>--port</string> <string>8848</string>
    <string>--proxy-headers</string>
    <string>--forwarded-allow-ips</string> <string>127.0.0.1</string>
  </array>
  <key>RunAtLoad</key>         <true/>
  <key>KeepAlive</key>         <true/>
  <key>StandardOutPath</key>   <string>/path/to/logs/dlp-copilot.log</string>
  <key>StandardErrorPath</key> <string>/path/to/logs/dlp-copilot.log</string>
</dict>
</plist>
```

加载服务用 `launchctl bootstrap gui/$(id -u) <plist>`。改完代码后执行
`launchctl kickstart -k gui/$(id -u)/<label>` 才会生效,因为常驻进程没有开 `--reload`。

`--proxy-headers` 不能省:uvicorn 要靠它按 `X-Forwarded-Proto` 识别出 https,
Secure cookie、HSTS 和 http→https 跳转都依赖这一点。

**2. 在 tunnel 配置中添加路由**(`~/.cloudflared/config.yml`,放在兜底的 `http_status:404` 之前):

```yaml
ingress:
  - hostname: dlp.example.com
    service: http://127.0.0.1:8848
  - service: http_status:404
```

```bash
cloudflared tunnel ingress validate
cloudflared tunnel route dns <tunnel-name> dlp.example.com
```

然后重启 cloudflared。本地托管配置的 tunnel 不支持热加载;如果同一条 tunnel 上还有其他服务,它们会中断几秒。

**3. 验证**:未登录访问 `/` 应该 303 跳到 `/login`,访问 `/api/status` 应该返回 401,
用 `http://` 访问应该 308 跳到 `https://`。

**排障经验**

- **打不开时先看应用在不在**。cloudflared 日志里出现 `connection refused`,说明是应用进程挂了,而不是 tunnel 或 DNS 的问题。
  注意 `KeepAlive` 只会拉起崩溃的进程,被 `launchctl bootout` 卸载的服务不会自动恢复。
- **新子域名在本机解析不出来**,不代表记录没有生效:部分网络会劫持或缓存 53 端口的 DNS 查询,
  连 `dig @<权威 NS>` 都可能返回 NXDOMAIN。改用 DoH 核实
  (`https://cloudflare-dns.com/dns-query?name=<host>&type=A`),再用 `curl --resolve <host>:443:<Cloudflare IP>` 测试链路。
- 服务跑在本机,**机器休眠时网站也会不可用**。

**可选的第二层防护**:在 Cloudflare Zero Trust 中给该子域名配置 Access(例如邮箱验证码)。
这样请求要先通过 Cloudflare 的身份验证,才能到达应用的登录页。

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

### 切换到真实租户

在 `.env` 中填好 SCM 凭证,再显式打开:

```bash
SCM_LIVE=true     # 默认 false。打开后,人工确认过的 push 会直接写入生产租户
```

重启服务后,在"SCM 现状"页签确认数据来源显示为真实租户;接入异常时可以用 `/api/scm/diagnose` 排查。
早期配置里的 `SCM_DATA_PATTERN_PATH` 已不再使用,端点固定为上文的 Enterprise DLP API。

## LLM 兜底路径(可选)

默认经 Portkey/AIRS AI Gateway 调用 OpenRouter **Qwen3 Coder Next**。
先在网关创建 OpenRouter Integration,填入自己的 OpenRouter API Key,仅绑定应用工作区,
并创建对应 Provider。应用仍使用该工作区原有的网关 API Key 与安全路由:

```dotenv
LLM_PROVIDER=portkey
PORTKEY_API_KEY=<workspace-api-key>
PORTKEY_BASE_URL=https://aigw.portkey.ai/v1
PORTKEY_MODEL=@openrouter/qwen/qwen3-coder-next
```

`PORTKEY_MODEL` 也可以指向其他集成,例如 `@ai-app/gpt-5.4-mini`;GPT-5 等推理模型会自动改用
`max_completion_tokens` 并去掉自定义 temperature。上游按地区拒绝请求时(OpenAI 返回 403
`unsupported_country_region_territory`),设置 `PORTKEY_PROXY=http://127.0.0.1:1095`,只有网关请求走该代理。

将 `openrouter` 换成自己的 Provider slug。`LLM_PROVIDER=portkey` 表示调用网关,
实际上游由完整模型标识选择。应用不会直接请求 OpenRouter 或绕过原有 AIRS 检查。
OpenRouter Key 保存在网关集成的凭据配置中,不要写入代码或文档。
实际的集成 slug 和模型权限以自己的 Portkey 工作区为准。网关若要求独立的
workspace virtual key,额外填写 `PORTKEY_VIRTUAL_KEY`。配置修改后需重启服务。
`/api/status` 显示所选 provider 与模型,不返回 Portkey 密钥。

若工作区绑定了 AIRS 围栏,需验证其允许本应用生成正则。源码检测可能将正则
识别为源代码并返回 HTTP 446。此时应为 DLP 应用单独配置安全 profile 与网关
API Key,将源码检测的 API action 设为 Allow 并保留检测日志,其他保护按原策略
保留。应用会明确报告围栏拦截,不会绕过围栏或回退其它模型。

保留旧的 Bedrock 直连 provider:显式设置 `LLM_PROVIDER=bedrock`,安装 `boto3`,
并填写 `AWS_*` 和 `BEDROCK_MODEL_ID`。Portkey 配置缺失或调用失败时不会自动
回退直连,以免绕过网关的治理配置。

两个关键设计:

1. **方言规格写进 system prompt**。模型不知道 SCM 只支持 PCRE 子集,不说清楚必然违规。
   实测对比:未加约束时"检测 Bearer 令牌"得到 `(?<=Bearer )[A-Za-z0-9._-]+`(后顾断言,
   会被 SCM 拒绝);加约束后模型自行改用完整匹配加分组,一次通过。
2. **校验失败带着错误重试**。validator 的错误码和修复建议直接喂回模型,
   一到两轮收敛;能确定性自动修复的(如 `\w`)则不浪费模型调用。

provider 通过 `generate_detailed()` 返回结构化结果(正则 + 规则名 + 邻近关键词)。
只实现 `Callable[[str], str]` 的 provider 同样兼容,但会丢失邻近关键词 ——
缺邻近关键词的规则上生产会被误报淹没,系统会就此告警。

## 附:获取 SCM service account 凭证

1. **创建 Service Account** —— SCM → Settings → Identity & Access → Add → Service Account。
   Client Secret **只显示一次**,请 Download CSV 存好。
2. **TSG ID** 藏在服务账号显示名里:`<名称>@<tsg_id>.iam.panserviceaccount`。
3. **分配角色**。建议先用只读角色联调 diff 预览,确认无误后再升读写。
   实测 superuser 角色即可访问 Enterprise DLP API,无需额外授权。
4. **验证凭证**:

```bash
curl -X POST https://auth.apps.paloaltonetworks.com/oauth2/access_token \
  -u "<client_id>:<client_secret>" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&scope=tsg_id:<tsg_id>"
```

5. 把凭证填入 `.env`,按上文[切换到真实租户](#切换到真实租户)操作。

access token 有效期只有 15 分钟,`ScmAuth` 会在过期前自动续期。

## 参考

- [Configure Regular Expressions](https://docs.paloaltonetworks.com/enterprise-dlp/administration/configure-enterprise-dlp/create-an-enterprise-dlp-data-pattern/configure-regular-expressions)
- [Create a Custom Data Pattern](https://docs.paloaltonetworks.com/enterprise-dlp/administration/configure-enterprise-dlp/create-an-enterprise-dlp-data-pattern/create-a-custom-data-pattern)
