#!/usr/bin/env python3
"""把本地新 jar 推送到部署主机并重启 web / collector 双进程，回读启动状态。

目标主机、用户、凭据均来自 deploy/ssh_helper.py（环境变量或 deploy/.env），
主机密钥强制校验固定 known_hosts（RejectPolicy，fail-closed）。
用法：python deploy/tools/deploy_jar.py
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEPLOY = os.path.dirname(HERE)
ROOT = os.path.dirname(DEPLOY)
JAR = os.path.join(ROOT, "backend", "target", "log-audit-system-1.0.0.jar")
REMOTE = "/opt/log-audit/backend/log-audit-system-1.0.0.jar"
sys.path.insert(0, DEPLOY)
import ssh_helper  # noqa: E402


def main():
    if not os.path.isfile(JAR):
        print(f"[FAIL] jar 不存在: {JAR}")
        return 1
    local_sha = hashlib.sha256(open(JAR, "rb").read()).hexdigest()
    print(f"[info] 本地 jar {os.path.getsize(JAR):,} bytes sha256={local_sha}")

    host = ssh_helper._required("DEPLOY_HOST")
    user = ssh_helper._required("DEPLOY_USER")
    pwd = ssh_helper._required("DEPLOY_SSH_PASSWORD")
    c = ssh_helper.connect(host=host, user=user, password=pwd)
    try:
        s = c.open_sftp()
        try:
            s.put(JAR, REMOTE + ".new")
            print("[OK] 上传完成:", s.stat(REMOTE + ".new").st_size, "bytes")
        finally:
            s.close()
        rc, out, err = ssh_helper.run(c, "sha256sum " + REMOTE + ".new", timeout=60)
        if rc != 0 or local_sha not in out:
            print("[FAIL] jar 校验失败:", out.strip(), err.strip())
            return 1

        remote_script = f"""
set -e
JAR={REMOTE}
cp -a "$JAR" "$JAR.bak-$(date +%Y%m%d-%H%M%S)"
mv -f "$JAR.new" "$JAR"
systemctl restart log-audit log-audit-collector
for i in $(seq 1 90); do
  sleep 1
  code=$(curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:8080/api/health/ready || true)
  if [ "$code" = "200" ]; then break; fi
done
echo "WEB=$(systemctl is-active log-audit) COLLECTOR=$(systemctl is-active log-audit-collector)"
echo "HEALTH=$(curl -s http://127.0.0.1:8080/api/health/ready || true)"
echo "JAR_SHA=$(sha256sum "$JAR" | cut -d' ' -f1)"
echo "=== 启动异常 ==="
journalctl -u log-audit -u log-audit-collector --since "120 seconds ago" --no-pager 2>/dev/null \\
  | grep -E "Started LogAuditApplication|配置参数启动校验通过|ERROR|Exception|Caused by" | tail -12 || true
"""
        rc, out, err = ssh_helper.sudo_run(c, remote_script, password=pwd, timeout=240)
        print(out.replace(pwd, "***"))
        if err.strip():
            print("[stderr]", err.strip().replace(pwd, "***")[:500])
        ok = ("WEB=active" in out and "COLLECTOR=active" in out
              and '"status":"UP"' in out and f"JAR_SHA={local_sha}" in out)
        if not ok:
            print("[FAIL] 后端未正常启动或校验失败，可按备份 jar 回滚")
            return 2
        return 0
    finally:
        c.close()


if __name__ == "__main__":
    sys.exit(main())
