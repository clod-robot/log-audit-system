#!/usr/bin/env python3
"""部署独立 syslog 采集进程（192.168.100.3）——第二步：采集零中断。

架构
----
同一份 jar，两个 systemd 进程，用 AUDIT_ROLE 环境变量区分：

  * log-audit       （主进程，:8080）AUDIT_ROLE=web, SYSLOG_ENABLED=false
                    → Web/API、Kafka 入库(LogConsumer)、告警落库、SSE 推送、大屏
  * log-audit-collector（采集进程，:8082）AUDIT_ROLE=collector, SYSLOG_ENABLED=true
                    → 独占 syslog 5140/5141/601，收包→解码→投递 Kafka(audit-normalized)
                    → 告警落库(RuleEngine)，SSE 经 Kafka(audit-alert-sse) 回主进程

采集进程不消费 audit-normalized（LogConsumer 只在 web 角色加载），无消费组冲突。
Web 蓝绿切换只重启主进程，采集进程不受影响 → 采集真正零中断。

流程
----
1. 生成 /opt/log-audit/backend/audit-collector.env（改角色/端口/内存/采集开关）
2. 主进程 audit.env 改 SYSLOG_ENABLED=false（停主进程采集，让出端口）
3. 写 systemd unit log-audit-collector.service
4. 重启主进程（让出采集端口）+ 启动采集进程
5. 验证：两进程 active、采集端口监听、健康探针、SyslogMessage 投递链路

用法：python deploy/tools/deploy_collector.py [--dry-run]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEPLOY = os.path.dirname(HERE)
ENV = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")

MAIN_ENV = "/opt/log-audit/backend/audit.env"
COLL_ENV = "/opt/log-audit/backend/audit-collector.env"
JAR = "/opt/log-audit/backend/log-audit-system-1.0.0.jar"
UNIT = "/etc/systemd/system/log-audit-collector.service"


def helper(*args, timeout=400):
    import subprocess
    cmd = [sys.executable, os.path.join(DEPLOY, "ssh_helper.py"), *args]
    p = subprocess.run(cmd, env=ENV, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def build_script():
    return f"""
set +e

echo "=== [0/6] 原子替换正式 jar（两进程共用）==="
if [ -f {JAR}.new ]; then
  sudo cp -a {JAR} {JAR}.bak-collector
  sudo mv {JAR}.new {JAR}
  echo "  jar replaced: $(stat -c %s {JAR}) bytes, md5=$(md5sum {JAR} | cut -d' ' -f1)"
else
  echo "  [info] 无 .new jar，沿用现有 jar"
fi

echo "=== [1/6] 生成采集进程 env ==="
sudo cp -a {MAIN_ENV} {COLL_ENV}
# 采集进程：角色=collector、Web 端口=8082、开启采集、内存收敛
sudo sed -i '/^AUDIT_ROLE=/d' {COLL_ENV}
echo 'AUDIT_ROLE=collector' | sudo tee -a {COLL_ENV} >/dev/null
sudo sed -i 's/^SERVER_PORT=.*/SERVER_PORT=8082/' {COLL_ENV}
sudo sed -i 's/^SYSLOG_ENABLED=.*/SYSLOG_ENABLED=true/' {COLL_ENV}
sudo sed -i '/^SYSLOG_TLS_ENABLED=/d' {COLL_ENV}
echo 'SYSLOG_TLS_ENABLED=true' | sudo tee -a {COLL_ENV} >/dev/null
sudo sed -i 's/^JAVA_OPTS=.*/JAVA_OPTS=-Xms256m -Xmx768m -XX:+UseG1GC -Dfile.encoding=UTF-8 -Duser.timezone=Asia\\/Shanghai/' {COLL_ENV}
echo "  collector env: $(sudo grep -E 'AUDIT_ROLE|SERVER_PORT|SYSLOG_ENABLED|JAVA_OPTS' {COLL_ENV})"

echo "=== [2/6] 主进程关闭采集（让出 5140/5141/601）==="
sudo sed -i '/^AUDIT_ROLE=/d' {MAIN_ENV}
echo 'AUDIT_ROLE=web' | sudo tee -a {MAIN_ENV} >/dev/null
sudo sed -i 's/^SYSLOG_ENABLED=.*/SYSLOG_ENABLED=false/' {MAIN_ENV}
sudo sed -i '/^SYSLOG_TLS_ENABLED=/d' {MAIN_ENV}
echo 'SYSLOG_TLS_ENABLED=false' | sudo tee -a {MAIN_ENV} >/dev/null
echo "  main env: $(sudo grep -E 'AUDIT_ROLE|SYSLOG_ENABLED|SYSLOG_TLS_ENABLED' {MAIN_ENV})"

echo "=== [3/6] 写采集进程 systemd unit ==="
sudo tee {UNIT} >/dev/null <<'UNITEOF'
[Unit]
Description=Log Audit Syslog Collector (independent process)
After=network.target docker.service
Wants=docker.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/log-audit/backend
EnvironmentFile=/opt/log-audit/backend/audit-collector.env
ExecStart=/bin/bash -c 'exec java $JAVA_OPTS -jar /opt/log-audit/backend/log-audit-system-1.0.0.jar'
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNITEOF
sudo systemctl daemon-reload

echo "=== [4/6] 重启主进程（让出采集端口）==="
sudo systemctl restart log-audit
for i in $(seq 1 45); do
  sleep 1
  curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:8080/api/health/ready 2>/dev/null | grep -q 200 && break
done
echo "  main: $(sudo systemctl is-active log-audit) $(curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:8080/api/health/ready)"

echo "=== [5/6] 启动采集进程 ==="
sudo systemctl enable log-audit-collector >/dev/null 2>&1
sudo systemctl restart log-audit-collector
for i in $(seq 1 45); do
  sleep 1
  sudo systemctl is-active --quiet log-audit-collector && break
done
echo "  collector: $(sudo systemctl is-active log-audit-collector)"

echo "=== [6/6] 验证 ==="
echo "MAIN_SERVICE=$(sudo systemctl is-active log-audit)"
echo "COLLECTOR_SERVICE=$(sudo systemctl is-active log-audit-collector)"
echo "MAIN_HEALTH=$(curl -s http://127.0.0.1:8080/api/health/ready)"
echo "--- syslog 端口监听（应由采集进程持有；端口可能被 sys_config 覆盖为 514）---"
sudo ss -lntup 2>/dev/null | grep -E ':514|:601' | awk '{{print $1, $5, $7}}'
echo "--- 采集进程启动日志 ---"
sudo journalctl -u log-audit-collector --since '90 seconds ago' --no-pager 2>/dev/null | grep -E 'Syslog UDP|Syslog TCP|Syslog TLS|规则引擎|Started LogAudit|ERROR|Exception' | tail -12
echo "--- 主进程采集器应已禁用 ---"
sudo journalctl -u log-audit --since '90 seconds ago' --no-pager 2>/dev/null | grep -E '接收器已禁用|Started LogAudit|ERROR' | tail -6
echo "COLLECTOR_DONE=1"
"""


def main():
    dry = "--dry-run" in sys.argv
    script = build_script()
    if dry:
        print(script)
        return 0
    # 写 cmd 文件并执行
    path = os.path.join(DEPLOY, "_deploy_collector.cmd")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    rc, out, err = helper("exec", "--cmd-file", path, timeout=450)
    print(out)
    if err.strip():
        print("[stderr]", err.strip()[:600])
    return 0 if "COLLECTOR_DONE=1" in out else 2


if __name__ == "__main__":
    sys.exit(main())
