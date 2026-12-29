#!/usr/bin/env python3
"""日志审计系统 EPS 软件层基准测试工具（在目标机本机执行）。

口径与 docs/日志审计EPS软件层基准测试提示词-2026-12-28.md 一致：
  采集 EPS   = Δ collector /api/metrics audit_logs_received_total / Δt
  处理 EPS   = Δ collector /api/metrics audit_alerts_evaluated_total / Δt（提交评估）
  评估完成   = Δ collector /api/metrics audit_logs_eval_completed_total / Δt
  入库 EPS   = Δ collector /api/metrics audit_logs_persisted_total / Δt（Kafka 管道）
  终态落库   = Δ MySQL audit_log 行数 / Δt
  终态事件   = Δ MySQL SUM(repeat_count) / Δt（含重复聚合的等价事件数）
  消费 EPS   = Δ web /api/metrics audit_logs_consumed_total / Δt（Kafka→MySQL 段）
  落库 EPS   = Δ web /api/metrics audit_logs_mysql_inserted_total / Δt
  综合 EPS   = min(采集, 处理, 入库, 终态落库)（保留基线口径）
  综合事件 EPS = min(采集, 评估完成, 入库, 终态事件)（聚合语义下的真实事件吞吐）
  版本B（ELK）追加：
  ES 写入 EPS = Δ ES _stats primaries.indexing.index_total / Δt（交叉核对 web audit_es_index_write_total）
  ELK 综合事件 EPS = min(采集, 评估完成, 入库, 终态事件, ES 写入 EPS)

用法示例：
  python3 eps_bench.py --warmup-rate 200 --warmup-duration 5 \
      --stages 200,500,1000 --duration 10 --settle 3 --out /tmp/eps_bench.json
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone

COLLECTOR_METRICS = "http://127.0.0.1:8082/api/metrics"
WEB_METRICS = "http://127.0.0.1:8080/api/metrics"
HEALTH = "http://127.0.0.1:8080/api/health/ready"
# 版本B（ELK）：ES 索引统计（读别名匹配全部周索引，只取 primaries 避免副本重复计数）
ES_STATS = "http://127.0.0.1:9200/audit-log-fulltext*/_stats/docs,indexing?filter_path=_all.primaries.docs.count,_all.primaries.indexing.index_total,_all.primaries.indexing.index_failed,_all.primaries.indexing.throttle_time_in_millis"
AUDIT_ENV = "/opt/log-audit/backend/audit.env"
METRICS_TOKEN_ENV = "AUDIT_METRICS_TOKEN"

# 仅保留 g-z 字母，避免被 MessageTemplateizer 的 isHexLike 归一；也不含 fail/login 等告警关键词
TOK_ALPHABET = "ghijklmnopqrstuvwxyz"
PAD_ALPHABET = "abcdefghijklmnopqrstuvwxyz"


def parse_metrics(url, token):
    out = {}
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=10) as resp:
        for line in resp.read().decode("utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                try:
                    out[parts[0]] = float(parts[1])
                except ValueError:
                    pass
    return out


DB_BASE_ID = 0


def _mysql_exec(sql, timeout=300):
    """以 audit.env 凭据执行只读查询，返回非空行列表；不输出任何凭据。"""
    cfg = {}
    with open(AUDIT_ENV, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                cfg[k] = v
    user = cfg.get("MYSQL_USER", "audit")
    password = cfg.get("MYSQL_PASSWORD", "")
    db = cfg.get("MYSQL_DATABASE", "log_audit")
    fd, cnf = tempfile.mkstemp(prefix="eps-my-", suffix=".cnf")
    os.fchmod(fd, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("[client]\nuser=%s\npassword=%s\n" % (user, password))
        out = subprocess.check_output(
            ["mysql", "--defaults-extra-file=" + cnf, "-N", db, "-e", sql],
            stderr=subprocess.DEVNULL, text=True, timeout=timeout)
        return [x.strip() for x in out.strip().splitlines() if x.strip()]
    finally:
        try:
            os.unlink(cnf)
        except OSError:
            pass


def db_capture_base():
    """记录压测开始前 audit_log 的最大主键，后续仅统计该主键之后的新增行。

    LIKE '%token%' 全表扫描在几十万行后需数十秒~数分钟，会把稳态窗口分母撑大，
    导致全部速率被稀释；主键区间扫描只读新增行，等价且常数级。
    """
    global DB_BASE_ID
    try:
        lines = _mysql_exec("SELECT COALESCE(MAX(id),0) FROM audit_log;", timeout=60)
        DB_BASE_ID = int(lines[0]) if lines else 0
    except Exception as e:  # noqa: BLE001
        DB_BASE_ID = 0
        print("DB baseline warn:", str(e)[:120], flush=True)
    print("DB baseline id=%d" % DB_BASE_ID, flush=True)


def mysql_audit_count():
    """返回 (主键基线之后的新增行数, 新增行的 SUM(repeat_count))。

    repeat_count 是 LogAggregator 重复日志聚合的计数：行数口径会低估真实事件吞吐，
    因此单独采集事件口径用于交叉验证。窗口内只取增量，绝对值不参与速率计算。
    """
    sql = ("SELECT COUNT(*) FROM audit_log WHERE id > %d; "
           "SELECT COALESCE(SUM(repeat_count),0) FROM audit_log WHERE id > %d;") % (DB_BASE_ID, DB_BASE_ID)
    lines = _mysql_exec(sql, timeout=300)
    return int(lines[0]), int(lines[1] if len(lines) > 1 else 0)


def es_stats():
    """版本B：读取 ES 索引写入总计数（primaries）。ES 不可达（版本A）时返回 unavailable。"""
    try:
        with urllib.request.urlopen(ES_STATS, timeout=12) as r:
            d = json.loads(r.read().decode("utf-8"))
        p = d.get("_all", {}).get("primaries", {})
        idx = p.get("indexing", {})
        return {
            "docs": int(p.get("docs", {}).get("count", 0)),
            "index_total": int(idx.get("index_total", 0)),
            "index_failed": int(idx.get("index_failed", 0)),
            "throttle_ms": int(idx.get("throttle_time_in_millis", 0)),
            "available": True,
        }
    except Exception as e:
        return {"docs": 0, "index_total": 0, "index_failed": 0, "throttle_ms": 0,
                "available": False, "error": str(e)[:120]}


def snapshot(token):
    db_rows, db_events = mysql_audit_count()
    return {
        "ts": time.time(),
        "collector": parse_metrics(COLLECTOR_METRICS, token),
        "web": parse_metrics(WEB_METRICS, token),
        "db_rows": db_rows,
        "db_events": db_events,
        "es": es_stats(),
    }


def build_payload(seq, pad_len):
    """构造 ~256B 唯一 Syslog RFC5424/ISO 前缀报文，避免模板重复聚合。"""
    token_chars = []
    n = seq
    for _ in range(12):
        token_chars.append(TOK_ALPHABET[n % len(TOK_ALPHABET)])
        n //= len(TOK_ALPHABET)
    tok = "".join(token_chars)
    ts = (datetime.now(timezone(timedelta(hours=8))).isoformat(timespec="milliseconds"))
    # 纯字母填充保证每条模板唯一（不受数字归一化影响）
    pad = "".join(PAD_ALPHABET[(seq + i * 7) % len(PAD_ALPHABET)] for i in range(pad_len))
    message = (
        "eps_bench_20261228 seq=%d tok=%s src_ip=192.168.100.21 "
        "user=benchsvc app=eps-bench pad=%s" % (seq, tok, pad)
    )
    return ("<134>%s epsbench-01 eps-bench[12345]: %s" % (ts, message)).encode("utf-8")


class Sender:
    def __init__(self, bind_ip, target_ip, port, rate, duration, pad_len, start_seq, workers):
        # 支持逗号分隔的多个本地源 IP：host WAF 按 ip saddr 限速时，
        # 多源总速率可超过单源上限，用于测量纯软件层聚合吞吐而不关闭防护。
        self.bind_ips = [x.strip() for x in bind_ip.split(",") if x.strip()] or [bind_ip]
        self.target_ip = target_ip
        self.port = port
        self.rate = rate
        self.duration = duration
        self.pad_len = pad_len
        self.seq = start_seq
        self.workers = workers
        self.stop = threading.Event()
        self.sent = 0
        self.errors = 0
        self.lock = threading.Lock()

    def run(self):
        deadline = time.monotonic() + self.duration
        per_tick = max(1, int(self.rate // 100 / self.workers))
        tick = 0.01
        local_seq = self.seq
        socks = []
        for ip in self.bind_ips:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((ip, 0))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
            socks.append(s)
        target = (self.target_ip, self.port)
        try:
            while not self.stop.is_set() and time.monotonic() < deadline:
                tick_at = time.monotonic()
                for _ in range(per_tick):
                    try:
                        sock = socks[local_seq % len(socks)]
                        sock.sendto(build_payload(local_seq, self.pad_len), target)
                        local_seq += 1
                        with self.lock:
                            self.sent += 1
                    except OSError:
                        local_seq += 1
                        with self.lock:
                            self.errors += 1
                sleep_for = tick - (time.monotonic() - tick_at)
                if sleep_for > 0:
                    time.sleep(sleep_for)
        finally:
            for s in socks:
                s.close()
            with self.lock:
                self.seq = local_seq


def send_stage(cfg, rate, duration, start_seq):
    bind_ips = [x.strip() for x in getattr(cfg, "bind").split(",") if x.strip()]
    workers = 1 if len(bind_ips) > 1 else min(4, max(1, rate // 500))
    # 每个 worker 持有独立 Sender 与独立序列段，避免多线程生成重复报文
    per_rate = max(1, rate // workers)
    senders = [
        Sender(getattr(cfg, "bind"), getattr(cfg, "host"), getattr(cfg, "port"),
               per_rate, duration, getattr(cfg, "pad_len"),
               start_seq + i * 20_000_000, 1)
        for i in range(workers)
    ]
    threads = [threading.Thread(target=s.run, daemon=True) for s in senders]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    next_seq = max(s.seq for s in senders) + 1
    return next_seq, sum(s.sent for s in senders), sum(s.errors for s in senders)


def delta_rate(a, b, key, scope="collector"):
    return round((b[scope].get(key, 0) - a[scope].get(key, 0)) / (b["ts"] - a["ts"]), 2)


def metric_delta(a, b, key, scope="collector"):
    return int(b[scope].get(key, 0) - a[scope].get(key, 0))


def compute_window(a, b, sent):
    dt = b["ts"] - a["ts"]
    c_metrics = [
        "audit_logs_received_total", "audit_logs_persisted_total",
        "audit_alerts_evaluated_total", "audit_logs_eval_completed_total",
        "audit_logs_eval_hint_skipped_total", "audit_logs_raw_gated_total",
        "audit_logs_suppressed_total",
        "audit_logs_backpressure_total", "audit_logs_direct_persist_total",
        "audit_logs_raw_sent_total", "audit_logs_raw_dropped_total",
        "audit_logs_ingest_rate_limited_total", "audit_alerts_eval_dropped_total",
        "audit_threatintel_pool_dropped_total", "audit_collect_stats_flush_failed_total",
    ]
    d = {k: delta_rate(a, b, k) for k in c_metrics}
    deltas = {k: metric_delta(a, b, k) for k in c_metrics}
    d["sent_eps"] = round(sent / dt, 2)
    d["db_rows_eps"] = round((b["db_rows"] - a["db_rows"]) / dt, 2)
    d["db_rows_delta"] = b["db_rows"] - a["db_rows"]
    d["db_events_eps"] = round((b["db_events"] - a["db_events"]) / dt, 2)
    d["db_events_delta"] = b["db_events"] - a["db_events"]
    d["dt_sec"] = round(dt, 2)
    d["deltas"] = deltas
    d["collector_pool_rejected_total"] = sum(
        metric_delta(a, b, "audit_pool_rejected_total{pool=\"%s\"}" % p)
        for p in ("parse", "compress", "index", "alert", "tiMatch",
                  "writePool", "ssePool", "aggregatePool", "notifyPool")
    )
    d["collector_pool_queue_max"] = max(
        b["collector"].get("audit_pool_queue_depth{pool=\"%s\"}" % p, 0)
        for p in ("parse", "compress", "index", "alert", "tiMatch",
                  "writePool", "ssePool", "aggregatePool", "notifyPool")
    )
    d["web_pool_rejected_total"] = sum(
        metric_delta(a, b, "audit_pool_rejected_total{pool=\"%s\"}" % p, "web")
        for p in ("parse", "compress", "index", "alert", "tiMatch",
                  "writePool", "ssePool", "aggregatePool", "notifyPool",
                  "consumeEnrich", "consumeDetect")
    )
    # OPT-K4：Kafka→MySQL 消费落库链路指标（web 进程）
    web_metrics = [
        "audit_logs_consumed_total", "audit_logs_consume_enriched_total",
        "audit_logs_mysql_inserted_total", "audit_logs_mysql_aggregated_total",
        "audit_logs_consume_detect_dropped_total", "audit_logs_consume_persist_ms_total",
    ]
    d["web_rates"] = {k: delta_rate(a, b, k, "web") for k in web_metrics}
    # OPT-E5：版本B（ELK）ES 写入指标 + ES 侧 _stats 文档计数
    es_metrics = [
        "audit_es_index_write_total", "audit_es_index_write_failed_total",
        "audit_es_index_write_retried_total", "audit_es_index_bulk_requests_total",
        "audit_es_index_bulk_failures_total", "audit_es_index_bulk_ms_total",
        "audit_es_index_bytes_total",
    ]
    d["es_web_rates"] = {k: delta_rate(a, b, k, "web") for k in es_metrics}
    d["es_web_deltas"] = {k: metric_delta(a, b, k, "web") for k in es_metrics}
    es_a = a.get("es") or {}
    es_b = b.get("es") or {}
    d["es_available"] = bool(es_b.get("available"))
    d["es_docs"] = es_b.get("docs", 0)
    d["es_docs_delta"] = es_b.get("docs", 0) - es_a.get("docs", 0)
    d["es_index_eps"] = round((es_b.get("index_total", 0) - es_a.get("index_total", 0)) / dt, 2)
    d["es_index_failed_delta"] = es_b.get("index_failed", 0) - es_a.get("index_failed", 0)
    d["es_throttle_ms_delta"] = es_b.get("throttle_ms", 0) - es_a.get("throttle_ms", 0)
    d["es_write_eps"] = d["es_web_rates"]["audit_es_index_write_total"]
    d["es_write_failed_delta"] = d["es_web_deltas"]["audit_es_index_write_failed_total"]
    d["es_bulk_requests_delta"] = d["es_web_deltas"]["audit_es_index_bulk_requests_total"]
    d["es_bulk_failures_delta"] = d["es_web_deltas"]["audit_es_index_bulk_failures_total"]
    d["es_retried_delta"] = d["es_web_deltas"]["audit_es_index_write_retried_total"]
    d["es_bulk_ms_delta"] = d["es_web_deltas"]["audit_es_index_bulk_ms_total"]
    d["consume_eps"] = d["web_rates"]["audit_logs_consumed_total"]
    d["mysql_insert_eps"] = d["web_rates"]["audit_logs_mysql_inserted_total"]
    d["consume_enrich_eps"] = d["web_rates"]["audit_logs_consume_enriched_total"]
    d["consume_detect_dropped"] = metric_delta(a, b, "audit_logs_consume_detect_dropped_total", "web")
    d["consume_persist_ms"] = metric_delta(a, b, "audit_logs_consume_persist_ms_total", "web")
    d["composite_eps"] = round(min(
        d["audit_logs_received_total"],
        d["audit_alerts_evaluated_total"],
        d["audit_logs_persisted_total"],
        d["db_rows_eps"],
    ), 2)
    d["composite_event_eps"] = round(min(
        d["audit_logs_received_total"],
        d["audit_logs_eval_completed_total"],
        d["audit_logs_persisted_total"],
        d["db_events_eps"],
    ), 2)
    # OPT-E5：ELK 综合事件 EPS = min(版本A 综合事件四分量, ES 写入 EPS)
    # 版本A（ES 不可达）不输出该字段，保持旧报告结构兼容
    if d["es_available"]:
        d["elk_composite_event_eps"] = round(min(
            d["audit_logs_received_total"],
            d["audit_logs_eval_completed_total"],
            d["audit_logs_persisted_total"],
            d["db_events_eps"],
            d["es_index_eps"],
        ), 2)
    d["jvm_heap_used_bytes"] = int(b["collector"].get("audit_jvm_memory_used_bytes", 0))
    d["jvm_threads_live"] = int(b["collector"].get("audit_jvm_threads_live", 0))
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.100.21")
    ap.add_argument("--bind", default="192.168.100.21")
    ap.add_argument("--port", type=int, default=5140)
    ap.add_argument("--stages", default="500,1000,2000,5000,10000")
    ap.add_argument("--duration", type=int, default=60)
    ap.add_argument("--settle", type=int, default=10)
    ap.add_argument("--warmup-rate", type=int, default=200)
    ap.add_argument("--warmup-duration", type=int, default=30)
    ap.add_argument("--pad-len", type=int, default=100)
    ap.add_argument("--metrics-token", default=os.environ.get(METRICS_TOKEN_ENV, ""))
    ap.add_argument("--out", default="/tmp/eps_bench_result.json")
    args = ap.parse_args()

    token = args.metrics_token
    stages = [int(x) for x in args.stages.split(",") if x.strip()]
    report = {
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S %z"),
        "target": "%s:%d" % (args.host, args.port),
        "bind": args.bind,
        "pad_len": args.pad_len,
        "warmup": {"rate": args.warmup_rate, "duration": args.warmup_duration},
        "stages": [],
    }
    seq = 1
    try:
        db_capture_base()
        # 预热
        if args.warmup_duration > 0:
            s0 = snapshot(token)
            seq, sent, errs = send_stage(args, args.warmup_rate, args.warmup_duration, seq)
            s1 = snapshot(token)
            report["warmup"]["sent"] = sent
            report["warmup"]["errors"] = errs
            report["warmup"]["window"] = compute_window(s0, s1, sent)
            print("WARMUP done sent=%d errs=%d" % (sent, errs), flush=True)

        for rate in stages:
            s0 = snapshot(token)
            half = args.duration // 2 if args.duration >= 40 else args.duration
            seq, sent_a, errs_a = send_stage(args, rate, half, seq)
            if args.duration >= 40:
                mid = snapshot(token)
                seq, sent_b, errs_b = send_stage(args, rate, args.duration - half, seq)
                sent = sent_a + sent_b
                errs = errs_a + errs_b
                s1 = snapshot(token)
                full = compute_window(s0, s1, sent)
                stage = {
                    "target_eps": rate,
                    "duration": args.duration,
                    "sent": sent,
                    "send_errors": errs,
                    "full_window": full,
                    "steady_window": compute_window(mid, s1, sent_b),
                }
            else:
                sent, errs = sent_a, errs_a
                s1 = snapshot(token)
                full = compute_window(s0, s1, sent)
                stage = {
                    "target_eps": rate,
                    "duration": args.duration,
                    "sent": sent,
                    "send_errors": errs,
                    "full_window": full,
                    "steady_window": full,
                }
            report["stages"].append(stage)
            w = stage["steady_window"]
            print(
                "STAGE target=%d sent_eps=%.1f recv_eps=%.1f eval_eps=%.1f "
                "eval_done=%.1f persist_eps=%.1f consume_eps=%.1f mysql_insert_eps=%.1f "
                "db_eps=%.1f db_event_eps=%.1f "
                "composite=%.1f composite_event=%.1f bp=%d suppressed=%d "
                "pool_rej=%d eval_drop=%d rate_lim=%d es_eps=%.1f es_write=%.1f "
                "es_fail=%d es_retry=%d es_bulk_req=%d elk_composite=%.1f" % (
                    rate, w["sent_eps"], w["audit_logs_received_total"],
                    w["audit_alerts_evaluated_total"], w["audit_logs_eval_completed_total"],
                    w["audit_logs_persisted_total"], w["consume_eps"], w["mysql_insert_eps"],
                    w["db_rows_eps"], w["db_events_eps"],
                    w["composite_eps"], w["composite_event_eps"],
                    w["deltas"]["audit_logs_backpressure_total"],
                    w["deltas"]["audit_logs_suppressed_total"],
                    w["collector_pool_rejected_total"],
                    w["deltas"]["audit_alerts_eval_dropped_total"],
                    w["deltas"]["audit_logs_ingest_rate_limited_total"],
                    w.get("es_index_eps", 0.0), w.get("es_write_eps", 0.0),
                    w.get("es_write_failed_delta", 0) + w.get("es_index_failed_delta", 0),
                    w.get("es_retried_delta", 0), w.get("es_bulk_requests_delta", 0),
                    w.get("elk_composite_event_eps", 0.0),
                ),
                flush=True,
            )
            time.sleep(args.settle)
    except Exception as e:
        report["error"] = repr(e)
        print("ERROR:", repr(e), file=sys.stderr, flush=True)
    finally:
        report["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S %z")
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        print("RESULT:", args.out, flush=True)


if __name__ == "__main__":
    main()
