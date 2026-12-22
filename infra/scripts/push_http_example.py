#!/usr/bin/env python3
"""最小 HTTP 接入推送示例（不内置任何密钥/样例日志）。

用法：
  export AUDIT_INGEST_TOKEN='<数据源明文令牌，仅首次创建时可见>'
  cat logs.txt | python3 infra/scripts/push_http_example.py --format text --gzip
  python3 infra/scripts/push_http_example.py --file events.json --format json --gzip

令牌只从环境变量读取；--gzip 时设置 Content-Encoding: gzip，服务端解压后仍受 2MB 与批量上限约束。
"""
import argparse
import gzip
import json
import os
import sys
import urllib.error
import urllib.request


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8080/api/ingest/http")
    ap.add_argument("--file", help="输入文件；不传则从标准输入读取")
    ap.add_argument("--format", choices=("json", "text"), default="json",
                    help="json: 每行作为 {\"message\": line} 组成数组；text: 原样按行推送")
    ap.add_argument("--gzip", action="store_true")
    ap.add_argument("--max-records", type=int, default=2000)
    args = ap.parse_args()

    token = os.environ.get("AUDIT_INGEST_TOKEN", "")
    if not token:
        ap.error("请设置环境变量 AUDIT_INGEST_TOKEN（数据源明文令牌）")

    with open(args.file, encoding="utf-8") if args.file else sys.stdin as fh:
        lines = [line.rstrip("\r\n") for line in fh if line.strip()]
    if not lines:
        print("无输入内容，未推送", file=sys.stderr)
        return 1
    if len(lines) > args.max_records:
        ap.error("输入 %d 行超过单次上限 %d，请分批推送" % (len(lines), args.max_records))

    body = json.dumps([{"message": line} for line in lines], ensure_ascii=False).encode("utf-8") \
        if args.format == "json" else "\n".join(lines).encode("utf-8")
    if args.gzip:
        body = gzip.compress(body, mtime=0)

    req = urllib.request.Request(args.url, data=body, method="POST")
    req.add_header("X-Ingest-Token", token)
    req.add_header("Content-Type", "application/json" if args.format == "json" else "text/plain")
    if args.gzip:
        req.add_header("Content-Encoding", "gzip")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            print(resp.status, resp.read().decode("utf-8", "replace"))
            return 0
    except urllib.error.HTTPError as e:
        print(e.code, e.read().decode("utf-8", "replace"), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
