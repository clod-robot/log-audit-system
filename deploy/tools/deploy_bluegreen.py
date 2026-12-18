#!/usr/bin/env python3
"""蓝绿部署：Web/API 秒级无损切换（192.168.100.3）。

原理（第二步采集器已独立为 log-audit-collector 进程）
--------------------------------------------------
syslog 采集已由独立进程 log-audit-collector 独占端口，主进程 SYSLOG_ENABLED=false，
不再占采集端口。因此蓝绿只切主进程，采集进程完全不受影响、零中断：

  1. 上传新 jar，原子替换正式 jar（备份旧版）
  2. 起临时实例 :8081（web 角色，同样不采集），用新 jar
  3. 等 /api/health/ready 通过（DB+Redis 就绪）
  4. nginx proxy_pass 切到 :8081 并 reload —— Web/API 此刻无损切到新版本
  5. 停旧 :8080 systemd → 用新 jar 重启 :8080（主进程恢复）
  6. 等 :8080 ready → nginx 切回 :8080 → 停临时 :8081

用户侧：Web/API 全程无感（两次瞬时切换，无 downtime）。
采集侧：完全不受影响——采集进程独立运行，日志持续经 Kafka 入库，零中断。
注意：本脚本只更新主进程所需的新 jar；若采集逻辑有变，需重启 log-audit-collector。

任一步失败自动回滚：nginx 切回 :8080、确保 :8080 服务在跑、清理临时实例。

用法：
    python deploy/tools/deploy_bluegreen.py            # 完整蓝绿切换
    python deploy/tools/deploy_bluegreen.py --dry-run  # 只生成远端命令不执行
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEPLOY = os.path.dirname(HERE)
ROOT = os.path.dirname(DEPLOY)
JAR = os.path.join(ROOT, "backend", "target", "log-audit-system-1.0.0.jar")

REMOTE_JAR = "/opt/log-audit/backend/log-audit-system-1.0.0.jar"
ENV_FILE = "/opt/log-audit/backend/audit.env"
NGINX_CONF = "/home/mzp/nginx-1.24.0/conf/conf.d/audit.conf"
NGINX_BIN = "/usr/local/nginx/sbin/nginx"
TEMP_INSTANCE = "/opt/log-audit/backend/.bluegreen-8081"
TEMP_LOG = "/opt/log-audit/backend/.bluegreen-8081.log"

ENV = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")


def helper(*args, timeout=400):
    import subprocess
    cmd = [sys.executable, os.path.join(DEPLOY, "ssh_helper.py"), *args]
    p = subprocess.run(cmd, env=ENV, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def build_remote_script():
    # nginx 切到临时实例 / 切回主实例：用 sed 精确替换 proxy_pass 行
    to_temp = (f"sudo sed -i 's#proxy_pass         http://127.0.0.1:8080;#"
               f"proxy_pass         http://127.0.0.1:8081;#' {NGINX_CONF}")
    to_main = (f"sudo sed -i 's#proxy_pass         http://127.0.0.1:8081;#"
               f"proxy_pass         http://127.0.0.1:8080;#' {NGINX_CONF}")
    nginx_reload = f"sudo {NGINX_BIN} -t && sudo {NGINX_BIN} -s reload"

    return f"""
set +e
JAR={REMOTE_JAR}
NGINX_CONF={NGINX_CONF}
TEMP_DIR={TEMP_INSTANCE}
TEMP_LOG={TEMP_LOG}

rollback() {{
  echo "[rollback] 恢复 nginx 指向 :8080"
  {to_main}
  {nginx_reload}
  echo "[rollback] 确保主服务 :8080 运行"
  sudo systemctl is-active --quiet log-audit || sudo systemctl start log-audit
  echo "[rollback] 清理临时实例"
  if [ -f "$TEMP_DIR/pid" ]; then sudo kill $(cat "$TEMP_DIR/pid") 2>/dev/null; fi
}}

echo "=== [1/7] 原子替换正式 jar（备份旧版）==="
sudo cp -a "$JAR" "$JAR.bak-bluegreen" || {{ echo "[FAIL] 备份失败"; exit 1; }}
sudo mv "$JAR.new" "$JAR" || {{ echo "[FAIL] 替换失败"; rollback; exit 1; }}
echo "[OK] 新 jar 就位 $(stat -c %s "$JAR") bytes"

echo "=== [2/7] 起临时实例 :8081（采集禁用）==="
sudo rm -rf "$TEMP_DIR"; sudo mkdir -p "$TEMP_DIR"
# audit.env 中 JAVA_OPTS 未加引号（含空格），source 会被 shell 误拆报错；
# 先过滤掉该行生成干净 env 文件，再显式 export 完整 JAVA_OPTS 字面值。
# 注意：TEMP_DIR 为 root 所有，重定向必须在 sudo 内执行，否则非 root shell 无写权限。
sudo bash -c "grep -v '^JAVA_OPTS=' {ENV_FILE} > {TEMP_INSTANCE}/env.clean"
sudo bash -c '
  set -a
  . {TEMP_INSTANCE}/env.clean
  set +a
  export JAVA_OPTS="-Xms1g -Xmx2g -XX:+UseG1GC -Dfile.encoding=UTF-8 -Duser.timezone=Asia/Shanghai"
  export SERVER_PORT=8081
  export SYSLOG_ENABLED=false
  export SYSLOG_TLS_ENABLED=false
  nohup java $JAVA_OPTS -jar {REMOTE_JAR} > {TEMP_LOG} 2>&1 &
  echo $! > {TEMP_INSTANCE}/pid
'
TEMP_PID=$(sudo cat "$TEMP_DIR/pid")
echo "[OK] 临时实例 PID=$TEMP_PID"

echo "=== [3/7] 等临时实例就绪 /api/health/ready ==="
TEMP_READY=0
for i in $(seq 1 45); do
  sleep 1
  CODE=$(curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:8081/api/health/ready 2>/dev/null)
  if [ "$CODE" = "200" ]; then TEMP_READY=1; break; fi
  if ! sudo kill -0 "$TEMP_PID" 2>/dev/null; then
    echo "[FAIL] 临时实例进程退出"; sudo tail -30 {TEMP_LOG}; break
  fi
done
if [ "$TEMP_READY" != "1" ]; then
  echo "[FAIL] 临时实例未就绪"; sudo tail -30 {TEMP_LOG}; rollback; exit 1
fi
echo "[OK] 临时实例 ready"

echo "=== [4/7] nginx 切流到 :8081（Web/API 无损）==="
{to_temp}
{nginx_reload}
if [ $? -ne 0 ]; then echo "[FAIL] nginx 切流失败"; rollback; exit 1; fi
echo "[OK] 流量已切到新版本 :8081"

echo "=== [5/7] 停旧 :8080 → 用新 jar 重启（采集恢复）==="
sudo systemctl stop log-audit
sleep 2
sudo systemctl start log-audit
echo "[OK] 主服务重启中"

echo "=== [6/7] 等 :8080 ready → nginx 切回 ==="
MAIN_READY=0
for i in $(seq 1 45); do
  sleep 1
  CODE=$(curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:8080/api/health/ready 2>/dev/null)
  if [ "$CODE" = "200" ]; then MAIN_READY=1; break; fi
done
if [ "$MAIN_READY" != "1" ]; then
  echo "[FAIL] 主服务未就绪"; sudo journalctl -u log-audit --since '60 seconds ago' --no-pager | grep -E 'ERROR|Exception|Caused by' | tail -10
  rollback; exit 1
fi
{to_main}
{nginx_reload}
echo "[OK] 流量已切回 :8080（新版本 + 采集）"

echo "=== [7/7] 停临时实例 :8081 ==="
sudo kill "$TEMP_PID" 2>/dev/null
sudo rm -rf "$TEMP_DIR"

echo "=== 最终状态 ==="
echo "SERVICE=$(sudo systemctl is-active log-audit)"
echo "HEALTH=$(curl -s http://127.0.0.1:8080/api/health/ready)"
echo "NGINX_PROXY=$(grep -o '127.0.0.1:80[0-9][0-9]' {NGINX_CONF} | head -1)"
echo "JAR_MD5=$(md5sum "$JAR" | cut -d' ' -f1)"
sudo journalctl -u log-audit --since '90 seconds ago' --no-pager 2>/dev/null | grep -E 'Started LogAuditApplication|ERROR|Exception' | tail -6
echo "BLUEGREEN_DONE=1"
"""


def main():
    dry = "--dry-run" in sys.argv
    if not os.path.isfile(JAR):
        print(f"[FAIL] 本地 jar 不存在: {JAR}")
        return 1
    print(f"[info] 本地新 jar {os.path.getsize(JAR):,} bytes")

    rc, out, err = helper("put", "--local", JAR, "--remote", REMOTE_JAR + ".new")
    if rc != 0:
        print(f"[FAIL] 上传失败 rc={rc} {out[:200]} {err[:300]}")
        return 1
    print("[OK] 新 jar 已上传到远端 .new")

    script = build_remote_script()
    path = os.path.join(DEPLOY, "_deploy_bluegreen.cmd")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)

    if dry:
        print("[dry-run] 远端命令已生成:", path)
        print(script)
        return 0

    rc, out, err = helper("exec", "--cmd-file", path, timeout=400)
    print(out)
    if err.strip():
        print("[stderr]", err.strip()[:500])
    return 0 if "BLUEGREEN_DONE=1" in out else 2


if __name__ == "__main__":
    sys.exit(main())
