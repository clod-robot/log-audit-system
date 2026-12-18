#!/usr/bin/env python3
"""把本地新 jar 推到 192.168.100.3 并重启服务，然后回读启动状态。

用法：python deploy/tools/deploy_jar.py
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEPLOY = os.path.dirname(HERE)
ROOT = os.path.dirname(DEPLOY)
JAR = os.path.join(ROOT, "backend", "target", "log-audit-system-1.0.0.jar")
REMOTE = "/opt/log-audit/backend/log-audit-system-1.0.0.jar"

ENV = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")


def helper(*args, timeout=300):
    cmd = [sys.executable, os.path.join(DEPLOY, "ssh_helper.py"), *args]
    p = subprocess.run(cmd, env=ENV, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def main():
    if not os.path.isfile(JAR):
        print(f"[FAIL] jar 不存在: {JAR}")
        return 1
    print(f"[info] 本地 jar {os.path.getsize(JAR):,} bytes")

    rc, out, err = helper("putdir" if os.path.isdir(JAR) else "put", "--local", JAR, "--remote", REMOTE + ".new")
    if rc != 0:
        print(f"[FAIL] 上传失败 rc={rc} {out[:200]} {err[:300]}")
        return 1
    print("[OK] 上传完成")

    script = f"""
set -e
sudo cp -a {REMOTE} {REMOTE}.bak-403
sudo mv {REMOTE}.new {REMOTE}
sudo systemctl restart log-audit
for i in $(seq 1 30); do
  sleep 1
  if curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:8080/actuator/health 2>/dev/null | grep -q 200; then break; fi
done
echo "STATUS=$(sudo systemctl is-active log-audit)"
echo "HEALTH=$(curl -s http://127.0.0.1:8080/actuator/health 2>/dev/null)"
echo "=== 启动异常 ==="
sudo journalctl -u log-audit --since "60 seconds ago" --no-pager 2>/dev/null | grep -E "Started LogAuditApplication|ERROR|Exception|Caused by" | tail -8
"""
    path = os.path.join(DEPLOY, "_deploy_403.cmd")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    rc, out, err = helper("exec", "--cmd-file", path)
    print(out)
    if err.strip():
        print("[stderr]", err.strip()[:500])
    return 0 if "STATUS=active" in out else 2


if __name__ == "__main__":
    sys.exit(main())
