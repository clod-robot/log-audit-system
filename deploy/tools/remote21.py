#!/usr/bin/env python3
"""运行远端命令 / 传输文件（默认 192.168.100.21），凭据来自环境变量或 deploy/.env。

特性：
- SSH 主机密钥强制校验（ssh_helper.RejectPolicy，fail-closed）；
- MySQL 口令不落在命令行：远端命令里用 `MYSQL_PWD="$MYSQL_PASSWORD" mysql ...`，
  由远端 `source /opt/log-audit/backend/audit.env` 提供；
- 支持本地文件 -> 远端执行（避免多层引号）。

用法：
  python deploy/tools/remote21.py run --cmd 'hostname' [--sudo] [--timeout 120]
  python deploy/tools/remote21.py script --file local.sh [--sudo] [--timeout 300]
  python deploy/tools/remote21.py put --local a --remote /tmp/a
  python deploy/tools/remote21.py get --remote /tmp/a --local a
环境变量：
  REMOTE21_HOST（默认 192.168.100.21）、REMOTE21_USER（默认 mao）、
  REMOTE21_PASSWORD（默认取 deploy/.env 的 DEPLOY_SSH_PASSWORD）
"""
import argparse
import os
import sys

DEPLOY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(DEPLOY)
sys.path.insert(0, DEPLOY)
import ssh_helper  # noqa: E402


def _connect():
    host = os.environ.get("REMOTE21_HOST", "192.168.100.21")
    user = os.environ.get("REMOTE21_USER", "mao")
    pwd = os.environ.get("REMOTE21_PASSWORD") or ssh_helper.get_setting("DEPLOY_SSH_PASSWORD")
    if not pwd:
        raise SystemExit("缺少 SSH 口令：设置 REMOTE21_PASSWORD 或 deploy/.env 的 DEPLOY_SSH_PASSWORD")
    return ssh_helper.connect(host=host, user=user, password=pwd)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="action", required=True)

    r = sub.add_parser("run")
    r.add_argument("--cmd", required=True)
    r.add_argument("--sudo", action="store_true")
    r.add_argument("--timeout", type=int, default=120)

    s = sub.add_parser("script")
    s.add_argument("--file", required=True)
    s.add_argument("--sudo", action="store_true")
    s.add_argument("--timeout", type=int, default=300)

    p = sub.add_parser("put")
    p.add_argument("--local", required=True)
    p.add_argument("--remote", required=True)

    g = sub.add_parser("get")
    g.add_argument("--remote", required=True)
    g.add_argument("--local", required=True)

    a = ap.parse_args()
    c = _connect()
    try:
        if a.action == "run":
            rc, out, err = (ssh_helper.sudo_run(c, a.cmd, timeout=a.timeout)
                            if a.sudo else ssh_helper.run(c, a.cmd, timeout=a.timeout))
        elif a.action == "script":
            with open(a.file, "r", encoding="utf-8", newline="\n") as fh:
                body = fh.read()
            rc, out, err = (ssh_helper.sudo_run(c, body, timeout=a.timeout)
                            if a.sudo else ssh_helper.run(c, body, timeout=a.timeout))
        elif a.action == "put":
            sftp = c.open_sftp()
            try:
                sftp.put(a.local, a.remote)
            finally:
                sftp.close()
            print(f"[OK] put {a.local} -> {a.remote}")
            return 0
        else:  # get
            sftp = c.open_sftp()
            try:
                sftp.get(a.remote, a.local)
            finally:
                sftp.close()
            print(f"[OK] get {a.remote} -> {a.local}")
            return 0
    finally:
        c.close()
    sys.stdout.write(out)
    if err.strip():
        sys.stderr.write("[stderr] " + err)
    return rc


if __name__ == "__main__":
    sys.exit(main())
