"""语料回归与性能守卫。

没有回归数据,客户不会也不该点"确认下发"。本模块回答两个问题:
  1. 这条规则漏检多少、误报多少?(recall / precision)
  2. 这条规则会不会拖垮检测引擎?

关于隔离(这是本模块最重要的设计约束):
SCM 使用 NFA 回溯引擎,一条形如 (a+)+b 的正则在几十字节输入上就会产生
指数级回溯。Python 的 re 在 C 层阻塞,线程无法中断,任何"先跑再看耗时"
的写法都会在第一次 search 上永久挂死 —— 包括语料匹配本身,而不只是性能探测。

因此:所有对不可信正则的匹配,统统在子进程内执行,由父进程硬超时 kill。
一次 evaluate 只付一次进程开销。
"""

from __future__ import annotations

import multiprocessing as mp
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

# 单次匹配作业的墙钟上限。超过即判定为不可接受的回溯风险。
DEFAULT_TIMEOUT_S = 3.0
# 单条输入的耗时阈值
THRESHOLD_MS = 250.0
# 低于此耗时则增长倍率不作数(测量噪声占主导)
MIN_MEANINGFUL_MS = 1.0


def _ctx():
    """优先 fork:纯 CPU 子进程无需重导入模块,开销远低于 spawn。"""
    try:
        return mp.get_context("fork")
    except ValueError:  # pragma: no cover - 非 POSIX 平台
        return mp.get_context("spawn")


@dataclass
class Match:
    start: int
    end: int
    text: str


@dataclass
class PerfResult:
    worst_ms: float
    scaling: str  # "linear" | "superlinear" | "catastrophic"
    detail: str = ""

    @property
    def safe(self) -> bool:
        return self.scaling == "linear"


@dataclass
class CorpusResult:
    regex: str
    total_positive: int = 0
    matched_positive: int = 0
    total_negative: int = 0
    false_positives: int = 0
    missed: List[str] = field(default_factory=list)
    false_matched: List[str] = field(default_factory=list)
    perf: Optional[PerfResult] = None
    error: Optional[str] = None

    @property
    def recall(self) -> float:
        """命中率:应检出的里面实际检出了多少。漏检的代价是数据泄露。"""
        if not self.total_positive:
            return 0.0
        return self.matched_positive / self.total_positive

    @property
    def false_positive_rate(self) -> float:
        """误报率:不该检出的里面误检了多少。误报的代价是业务被拦、规则被弃用。"""
        if not self.total_negative:
            return 0.0
        return self.false_positives / self.total_negative

    @property
    def precision(self) -> float:
        detected = self.matched_positive + self.false_positives
        if not detected:
            return 0.0
        return self.matched_positive / detected

    @property
    def ready_for_production(self) -> bool:
        """建议放行的门槛。任一不满足都应挡在人工确认之前。"""
        if self.error:
            return False
        if self.perf and not self.perf.safe:
            return False
        return self.recall >= 0.95 and self.false_positive_rate <= 0.05

    def summary(self) -> str:
        if self.error:
            return f"无法评估:{self.error}"
        parts = [
            f"命中率 {self.recall:.1%} ({self.matched_positive}/{self.total_positive})",
            f"误报率 {self.false_positive_rate:.1%} "
            f"({self.false_positives}/{self.total_negative})",
        ]
        if self.perf:
            parts.append(f"性能 {self.perf.scaling} (最坏 {self.perf.worst_ms:.1f}ms)")
        return " | ".join(parts)


# --- 子进程作业 ---------------------------------------------------------
# 这些函数在子进程内运行。它们可能永不返回 —— 那正是父进程要 kill 的情况。


# 病理种子:构造"前缀大量匹配、整体注定失败"的输入,这是回溯爆炸的触发条件。
# 结尾的 ! 和 X 确保绝大多数 DLP 正则无法匹配成功,从而必须走完回溯。
_PATHOLOGICAL_SEEDS = (
    "a" * 24 + "!",
    "0" * 24 + "!",
    "a0" * 12 + "!",
    "aA0-_." * 6 + "!",
)

_SEVERITY = {"linear": 0, "superlinear": 1, "catastrophic": 2}


def _probe_one(rx, base: str) -> Dict[str, Any]:
    """对单个种子做输入放大测量。"""
    timings = []
    for size in (32, 128, 512):
        payload = (base * (size // max(len(base), 1) + 1))[:size]
        t0 = time.perf_counter()
        rx.search(payload)
        elapsed = (time.perf_counter() - t0) * 1000
        timings.append((size, elapsed))
        if elapsed > THRESHOLD_MS:
            return {
                "worst_ms": elapsed,
                "scaling": "catastrophic",
                "detail": f"在 {size} 字节输入上耗时 {elapsed:.1f}ms,"
                f"超过 {THRESHOLD_MS:.0f}ms 阈值。",
            }

    worst = max(t for _, t in timings)
    first, last = timings[0][1], timings[-1][1]
    growth = (last / first) if first > 1e-6 else 1.0

    # 绝对耗时过小时,增长倍率是测量噪声而非信号:0.0001ms → 0.003ms 就是 30 倍,
    # 但两者都微不足道。真正的灾难性回溯必然在绝对时间上暴露(见上面的阈值分支),
    # 不需要靠倍率去猜。没有这道门槛,JWT 这类正常模式会被误判为 superlinear。
    if worst < MIN_MEANINGFUL_MS:
        return {
            "worst_ms": worst,
            "scaling": "linear",
            "detail": f"最坏耗时 {worst:.3f}ms,远低于可测量阈值,无性能风险。",
        }

    # 输入放大 16 倍,线性增长应在 16 倍上下,留余量到 40
    if growth > 40:
        return {
            "worst_ms": worst,
            "scaling": "catastrophic",
            "detail": f"输入放大 16 倍,耗时增长 {growth:.0f} 倍,呈指数回溯特征。",
        }
    if growth > 24:
        return {
            "worst_ms": worst,
            "scaling": "superlinear",
            "detail": f"输入放大 16 倍,耗时增长 {growth:.0f} 倍。",
        }
    return {
        "worst_ms": worst,
        "scaling": "linear",
        "detail": f"耗时随输入线性增长(×{growth:.1f})。",
    }


def _probe_perf(rx, seed: str) -> Dict[str, Any]:
    """输入放大探测,取所有种子中的最坏结果。

    病理种子恒定参与,不可被用户语料替代:灾难性回溯只在匹配**失败**时爆发,
    而用户提供的正样本通常是能匹配成功的 —— 若只用语料做种子,
    (a+)+b 这类正则会被测成 "linear",给出致命的安全假象。
    """
    seeds = list(_PATHOLOGICAL_SEEDS)
    if seed.strip():
        seeds.append(seed)

    worst_result = None
    for base in seeds:
        r = _probe_one(rx, base)
        if worst_result is None or (
            _SEVERITY[r["scaling"]] > _SEVERITY[worst_result["scaling"]]
            or (
                _SEVERITY[r["scaling"]] == _SEVERITY[worst_result["scaling"]]
                and r["worst_ms"] > worst_result["worst_ms"]
            )
        ):
            worst_result = r
        if worst_result["scaling"] == "catastrophic":
            break
    return worst_result


def _evaluate_worker(regex, positives, negatives, check_perf, conn):
    """在子进程中完成全部匹配工作,一次性回传结果。"""
    try:
        rx = re.compile(regex)
    except re.error as exc:
        conn.send({"error": f"正则无法编译:{exc}"})
        return

    out: Dict[str, Any] = {
        "matched_positive": 0,
        "false_positives": 0,
        "missed": [],
        "false_matched": [],
        "perf": None,
    }

    # 性能探测放在语料匹配之前:若这条正则会爆,父进程在这里就 kill 掉,
    # 不会白白卡在后面的样本循环里。
    if check_perf:
        seed = " ".join(list(positives)[:5] + list(negatives)[:5])
        out["perf"] = _probe_perf(rx, seed)
        if out["perf"]["scaling"] == "catastrophic":
            # 已确认会爆炸,不必再拿语料去冒挂死的风险
            out["skipped_corpus"] = True
            conn.send(out)
            return

    for s in positives:
        if rx.search(s):
            out["matched_positive"] += 1
        else:
            out["missed"].append(s)

    for s in negatives:
        if rx.search(s):
            out["false_positives"] += 1
            out["false_matched"].append(s)

    conn.send(out)


def _scan_worker(regex, text, limit, conn):
    try:
        rx = re.compile(regex)
    except re.error:
        conn.send([])
        return
    out = []
    for m in rx.finditer(text):
        out.append((m.start(), m.end(), m.group(0)))
        if len(out) >= limit:
            break
    conn.send(out)


def _run_isolated(target, args, timeout_s: float):
    """在子进程中执行 target,超时则强制终止。

    返回 (result, timed_out)。这是本模块唯一允许触碰不可信正则的入口。
    """
    ctx = _ctx()
    parent_conn, child_conn = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=target, args=args + (child_conn,), daemon=True)
    proc.start()
    child_conn.close()

    result = None
    timed_out = True
    if parent_conn.poll(timeout_s):
        try:
            result = parent_conn.recv()
            timed_out = False
        except EOFError:
            result = None
    parent_conn.close()

    if proc.is_alive():
        proc.terminate()
        proc.join(1.0)
        if proc.is_alive():  # pragma: no cover - terminate 通常足够
            proc.kill()
            proc.join(1.0)
    else:
        proc.join(1.0)

    return result, timed_out


# --- 公开 API -----------------------------------------------------------


def check_performance(
    regex: str, seed: str = "", timeout_s: float = DEFAULT_TIMEOUT_S
) -> PerfResult:
    """探测灾难性回溯。始终在隔离子进程中执行。"""

    result, timed_out = _run_isolated(_perf_entry, (regex, seed), timeout_s)
    if timed_out or result is None:
        return PerfResult(
            timeout_s * 1000,
            "catastrophic",
            f"匹配超过 {timeout_s:.1f}s 硬超时未返回,已强制终止。"
            "该正则在 SCM 的回溯引擎上会拖垮检测,必须重写。",
        )
    return PerfResult(result["worst_ms"], result["scaling"], result["detail"])


def _perf_entry(regex, seed, conn):
    """check_performance 的子进程入口(需为模块级函数以兼容 spawn)。"""
    try:
        conn.send(_probe_perf(re.compile(regex), seed))
    except re.error as exc:
        conn.send({
            "worst_ms": 0.0,
            "scaling": "catastrophic",
            "detail": f"正则无法编译:{exc}",
        })


def scan_text(
    regex: str, text: str, limit: int = 500, timeout_s: float = DEFAULT_TIMEOUT_S
) -> List[Match]:
    """在一段文本中找出全部匹配,供 Web UI 高亮预览。"""
    result, timed_out = _run_isolated(_scan_worker, (regex, text, limit), timeout_s)
    if timed_out or not result:
        return []
    return [Match(s, e, t) for s, e, t in result]


def evaluate(
    regex: str,
    positives: Sequence[str],
    negatives: Sequence[str] = (),
    check_perf: bool = True,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> CorpusResult:
    """对一条正则做语料回归。

    positives: 应当被检出的样本(漏了 = 数据泄露)
    negatives: 不应被检出的样本(误检 = 业务被拦)
    """
    result = CorpusResult(
        regex=regex, total_positive=len(positives), total_negative=len(negatives)
    )

    payload, timed_out = _run_isolated(
        _evaluate_worker,
        (regex, list(positives), list(negatives), check_perf),
        timeout_s,
    )

    if timed_out or payload is None:
        result.error = (
            f"匹配超过 {timeout_s:.1f}s 硬超时未返回,已强制终止。"
            "该正则存在灾难性回溯,严禁下发到 SCM。"
        )
        result.perf = PerfResult(timeout_s * 1000, "catastrophic", result.error)
        return result

    if "error" in payload:
        result.error = payload["error"]
        return result

    result.matched_positive = payload["matched_positive"]
    result.false_positives = payload["false_positives"]
    result.missed = payload["missed"]
    result.false_matched = payload["false_matched"]
    if payload.get("perf"):
        p = payload["perf"]
        result.perf = PerfResult(p["worst_ms"], p["scaling"], p["detail"])

    return result
