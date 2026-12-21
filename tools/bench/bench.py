#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
日志审计系统检索/写入压测脚本（R1，纯 Python 3 标准库，无第三方依赖）。

子命令:
  write      并发写入：POST /api/ingest/http（数据源令牌 X-Ingest-Token）
  search     并发检索：POST /api/logs/search?page=&size=（JWT Bearer）
  stats      并发字段聚合：GET /api/logs/aggregate?field=&size=&startTime=&endTime=（JWT Bearer）
  selfcheck  离线自检（不联网，验证统计函数/参数解析/目标守卫）

安全阀: 默认只允许 localhost / 回环 / RFC1918 内网地址，其它目标必须显式 --force。
--dry-run: 只打印将要发送的请求，不发任何网络包。

示例:
  # 1) 写入 2000 条，4 并发，每批 100 条（令牌在数据源管理里生成/查看）
  python3 tools/bench/bench.py write --ingest-token <TOKEN> --total 2000 --batch-size 100 --concurrency 4

  # 2) 近 7 天关键字检索 200 次，8 并发（JWT 从浏览器登录态获取）
  python3 tools/bench/bench.py search --token <JWT> --range 7d --keyword error --requests 200 --concurrency 8

  # 3) 近 1 天 sourceIp Top10 聚合 100 次
  python3 tools/bench/bench.py stats --token <JWT> --field sourceIp --size 10 --range 1d --requests 100
"""
import argparse
import ipaddress
import json
import math
import os
import random
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

DEFAULT_BASE = "http://127.0.0.1:8080"


# ----------------------------------------------------------------------------
# 纯函数区（selfcheck 覆盖）
# ----------------------------------------------------------------------------
def percentile(sorted_values, p):
    """最近秩百分位：sorted_values 须已升序；空列表返回 0.0"""
    if not sorted_values:
        return 0.0
    k = max(0, min(len(sorted_values) - 1, math.ceil(p / 100.0 * len(sorted_values)) - 1))
    return float(sorted_values[k])


def parse_range(spec):
    """把 1d / 7d / 30d / 1y / 12h 解析为 (start, end) 的 'yyyy-MM-dd HH:mm:ss' 字符串"""
    now = datetime.now()
    unit = spec[-1].lower()
    n = int(spec[:-1])
    if n <= 0:
        raise ValueError("range 必须为正数: " + spec)
    if unit == "d":
        delta = timedelta(days=n)
    elif unit == "h":
        delta = timedelta(hours=n)
    elif unit == "m":
        delta = timedelta(minutes=n)
    elif unit == "w":
        delta = timedelta(weeks=n)
    elif unit == "y":
        delta = timedelta(days=365 * n)
    else:
        raise ValueError("不支持的 range 单位(支持 h/d/w/m/y): " + spec)
    fmt = "%Y-%m-%d %H:%M:%S"
    return (now - delta).strftime(fmt), now.strftime(fmt)


def gen_log(i, ts=None):
    """生成一条归一化后的结构化日志（HTTP 接入 JSON 对象）"""
    ts = ts or datetime.now()
    return {
        "logTime": ts.strftime("%Y-%m-%d %H:%M:%S"),
        "logType": "syslog",
        "vendor": "bench",
        "product": "bench",
        "eventName": "bench_login",
        "eventCategory": "authentication",
        "sourceIp": "10.%d.%d.%d" % (i % 250, (i // 250) % 250, (i // 62500) % 250 + 1),
        "destIp": "10.0.0.%d" % (i % 200 + 1),
        "userName": "bench-user-%d" % (i % 200),
        "hostName": "bench-host-%d" % (i % 50),
        "protocol": "tcp",
        "threatLevel": random.choice([1, 1, 1, 2, 2, 3]),
        "rawMessage": "bench log #%d user=bench-user-%d action=login result=%s"
                      % (i, i % 200, random.choice(["ok", "fail"])),
    }


def is_private_addr(host):
    """解析主机名并判断是否全部为回环/内网地址；解析失败返回 False"""
    if host in ("localhost",):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return False
    if not infos:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not (ip.is_loopback or ip.is_private or ip.is_link_local):
            return False
    return True


def target_guard(base_url, force):
    """安全阀：非内网/回环目标直接拒绝，除非 --force"""
    host = urllib.parse.urlparse(base_url).hostname or ""
    if not force and not is_private_addr(host):
        sys.stderr.write("[拒绝] 目标 %s 不是内网/回环地址；确实要压测请加 --force\n" % host)
        sys.exit(2)


# ----------------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------------
def http_call(method, url, body=None, headers=None, timeout=30):
    """返回 (http_status, parsed_json_or_none, latency_ms, error_text_or_none)"""
    data = None
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            ms = (time.perf_counter() - t0) * 1000.0
            parsed = None
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                pass
            return resp.status, parsed, ms, None
    except urllib.error.HTTPError as e:
        ms = (time.perf_counter() - t0) * 1000.0
        try:
            parsed = json.loads(e.read().decode("utf-8"))
        except Exception:
            parsed = None
        return e.code, parsed, ms, "HTTP %d" % e.code
    except Exception as e:  # 连接失败/超时
        ms = (time.perf_counter() - t0) * 1000.0
        return 0, None, ms, str(e)


def summarize(name, latencies, elapsed_s, ok, fail, extra=None):
    lat = sorted(latencies)
    out = {
        "name": name,
        "requests": len(lat),
        "ok": ok,
        "failed": fail,
        "elapsed_s": round(elapsed_s, 3),
        "rps": round(len(lat) / elapsed_s, 2) if elapsed_s > 0 else 0.0,
        "latency_ms": {
            "min": round(lat[0], 2) if lat else 0.0,
            "p50": round(percentile(lat, 50), 2),
            "p95": round(percentile(lat, 95), 2),
            "p99": round(percentile(lat, 99), 2),
            "max": round(lat[-1], 2) if lat else 0.0,
            "avg": round(sum(lat) / len(lat), 2) if lat else 0.0,
        },
    }
    if extra:
        out.update(extra)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return out


def api_ok(status, parsed):
    return status == 200 and isinstance(parsed, dict) and parsed.get("code") == 200


# ----------------------------------------------------------------------------
# 子命令
# ----------------------------------------------------------------------------
def cmd_write(a):
    base = a.base_url.rstrip("/")
    target_guard(base, a.force)
    token = a.ingest_token or os.environ.get("AUDIT_INGEST_TOKEN", "")
    if not token:
        sys.exit("缺少写入令牌: --ingest-token 或环境变量 AUDIT_INGEST_TOKEN")
    url = base + "/api/ingest/http"
    total = a.total
    batch = min(max(1, a.batch_size), 2000)  # 服务端单请求上限 2000 条
    jobs = []
    for start in range(0, total, batch):
        n = min(batch, total - start)
        jobs.append([gen_log(start + j) for j in range(n)])
    if a.dry_run:
        one = jobs[0][0]
        print(json.dumps({"method": "POST", "url": url,
                          "headers": {"X-Ingest-Token": "<hidden>"},
                          "batches": len(jobs), "batchSize": batch,
                          "firstItem": one}, ensure_ascii=False, indent=2))
        return None
    lat = []
    lock = threading.Lock()
    ok = [0]
    fail = [0]
    accepted = [0]
    errors = []
    t_start = time.perf_counter()
    min_interval = (1.0 / a.rps) if a.rps and a.rps > 0 else 0.0
    next_slot = [time.perf_counter()]

    def one(batch_items):
        if min_interval > 0:
            with lock:
                now = time.perf_counter()
                slot = max(next_slot[0], now)
                next_slot[0] = slot + min_interval
            wait = slot - time.perf_counter()
            if wait > 0:
                time.sleep(wait)
        st, js, ms, err = http_call("POST", url, batch_items,
                                    {"X-Ingest-Token": token}, timeout=a.timeout)
        with lock:
            lat.append(ms)
            if api_ok(st, js):
                ok[0] += 1
                d = js.get("data") or {}
                accepted[0] += int(d.get("accepted") or 0)
            else:
                fail[0] += 1
                if len(errors) < 5:
                    errors.append(err or (js or {}).get("message") or "status=%s" % st)

    with ThreadPoolExecutor(max_workers=a.concurrency) as pool:
        list(pool.map(one, jobs))
    elapsed = time.perf_counter() - t_start
    res = summarize("write", lat, elapsed, ok[0], fail[0], extra={
        "sentItems": total, "acceptedItems": accepted[0],
        "achievedDocsPerSec": round(accepted[0] / elapsed, 1) if elapsed > 0 else 0.0,
        "errors": errors,
    })
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=2)
    return res


def _auth_headers(token):
    if not token:
        sys.exit("缺少 JWT: --token 或环境变量 AUDIT_TOKEN（浏览器登录后从请求头获取）")
    return {"Authorization": "Bearer " + token}


def cmd_search(a):
    base = a.base_url.rstrip("/")
    target_guard(base, a.force)
    headers = _auth_headers(a.token or os.environ.get("AUDIT_TOKEN", ""))
    start, end = parse_range(a.range)
    qs = urllib.parse.urlencode({"page": a.page, "size": a.size})
    url = base + "/api/logs/search?" + qs
    body = {"startTime": start, "endTime": end}
    if a.keyword:
        body["keyword"] = a.keyword
    if a.dry_run:
        print(json.dumps({"method": "POST", "url": url, "headers": {"Authorization": "Bearer <hidden>"},
                          "body": body}, ensure_ascii=False, indent=2))
        return None
    lat = []
    lock = threading.Lock()
    ok = [0]
    fail = [0]
    totals = []
    errors = []

    def one(_):
        st, js, ms, err = http_call("POST", url, body, headers, timeout=a.timeout)
        with lock:
            lat.append(ms)
            if api_ok(st, js):
                ok[0] += 1
                d = js.get("data") or {}
                if len(totals) < 20 and isinstance(d.get("total"), (int, float)):
                    totals.append(int(d["total"]))
            else:
                fail[0] += 1
                if len(errors) < 5:
                    errors.append(err or (js or {}).get("message") or "status=%s" % st)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=a.concurrency) as pool:
        list(pool.map(one, range(a.requests)))
    elapsed = time.perf_counter() - t0
    res = summarize("search", lat, elapsed, ok[0], fail[0], extra={
        "range": a.range, "keyword": a.keyword or "", "pageSize": a.size,
        "sampleTotal": totals[:5], "errors": errors,
    })
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=2)
    return res


def cmd_stats(a):
    base = a.base_url.rstrip("/")
    target_guard(base, a.force)
    headers = _auth_headers(a.token or os.environ.get("AUDIT_TOKEN", ""))
    start, end = parse_range(a.range)
    qs = urllib.parse.urlencode({"field": a.field, "size": a.size,
                                 "startTime": start, "endTime": end})
    url = base + "/api/logs/aggregate?" + qs
    if a.dry_run:
        print(json.dumps({"method": "GET", "url": url,
                          "headers": {"Authorization": "Bearer <hidden>"}}, ensure_ascii=False, indent=2))
        return None
    lat = []
    lock = threading.Lock()
    ok = [0]
    fail = [0]
    bucket_counts = []
    errors = []

    def one(_):
        st, js, ms, err = http_call("GET", url, None, headers, timeout=a.timeout)
        with lock:
            lat.append(ms)
            if api_ok(st, js):
                ok[0] += 1
                d = js.get("data") or {}
                if len(bucket_counts) < 10 and isinstance(d.get("buckets"), list):
                    bucket_counts.append(len(d["buckets"]))
            else:
                fail[0] += 1
                if len(errors) < 5:
                    errors.append(err or (js or {}).get("message") or "status=%s" % st)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=a.concurrency) as pool:
        list(pool.map(one, range(a.requests)))
    elapsed = time.perf_counter() - t0
    res = summarize("stats", lat, elapsed, ok[0], fail[0], extra={
        "field": a.field, "range": a.range, "sampleBuckets": bucket_counts[:5], "errors": errors,
    })
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=2)
    return res


def cmd_selfcheck(_a):
    """离线自检：不联网，验证脚本纯函数与守卫逻辑"""
    assert percentile([], 95) == 0.0
    assert percentile([1, 2, 3, 4, 5], 50) == 3.0
    assert percentile([1, 2, 3, 4, 5], 95) == 5.0
    s, e = parse_range("7d")
    d0 = datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
    d1 = datetime.strptime(e, "%Y-%m-%d %H:%M:%S")
    assert (d1 - d0).days == 7
    for spec in ("1h", "30d", "1y"):
        parse_range(spec)
    try:
        parse_range("7x")
        raise AssertionError("非法单位应报错")
    except ValueError:
        pass
    log = gen_log(1)
    for k in ("logTime", "sourceIp", "userName", "hostName", "rawMessage", "eventName"):
        assert k in log and log[k], "缺少字段 " + k
    assert is_private_addr("127.0.0.1") and is_private_addr("localhost")
    assert not is_private_addr("8.8.8.8")
    # 目标守卫：公网地址必须被拒绝（--force=false）
    try:
        target_guard("http://8.8.8.8:8080", False)
        raise AssertionError("公网目标应被拒绝")
    except SystemExit:
        pass
    print("selfcheck OK: percentile / parse_range / gen_log / target_guard")
    return None


def build_parser():
    p = argparse.ArgumentParser(description="日志审计系统压测脚本（R1）")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--base-url", default=DEFAULT_BASE, help="后端地址，默认 " + DEFAULT_BASE)
        sp.add_argument("--force", action="store_true", help="允许压测非内网目标（默认拒绝）")
        sp.add_argument("--dry-run", action="store_true", help="只打印请求不发包")
        sp.add_argument("--timeout", type=float, default=30.0, help="单请求超时秒")
        sp.add_argument("--json-out", default="", help="结果写入 JSON 文件")

    w = sub.add_parser("write", help="并发写入压测（/api/ingest/http）")
    common(w)
    w.add_argument("--ingest-token", default="", help="数据源令牌（或环境变量 AUDIT_INGEST_TOKEN）")
    w.add_argument("--total", type=int, default=1000)
    w.add_argument("--batch-size", type=int, default=100)
    w.add_argument("--concurrency", type=int, default=4)
    w.add_argument("--rps", type=float, default=0, help="目标批/秒（0=不限速）")

    s = sub.add_parser("search", help="并发检索压测（/api/logs/search）")
    common(s)
    s.add_argument("--token", default="", help="JWT（或环境变量 AUDIT_TOKEN）")
    s.add_argument("--range", default="7d", help="时间窗: 1h/1d/7d/30d/1y")
    s.add_argument("--keyword", default="")
    s.add_argument("--page", type=int, default=1)
    s.add_argument("--size", type=int, default=20)
    s.add_argument("--requests", type=int, default=100)
    s.add_argument("--concurrency", type=int, default=4)

    st = sub.add_parser("stats", help="并发字段聚合压测（/api/logs/aggregate）")
    common(st)
    st.add_argument("--token", default="")
    st.add_argument("--range", default="7d")
    st.add_argument("--field", default="sourceIp",
                    help="白名单字段：logType/sourceIp/destIp/userName/hostName/eventCategory/"
                         "eventName/threatLevel/parseStatus/vendor/product/protocol")
    st.add_argument("--size", type=int, default=10)
    st.add_argument("--requests", type=int, default=100)
    st.add_argument("--concurrency", type=int, default=4)

    c = sub.add_parser("selfcheck", help="离线自检")
    common(c)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    fn = {"write": cmd_write, "search": cmd_search, "stats": cmd_stats, "selfcheck": cmd_selfcheck}[args.cmd]
    fn(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
