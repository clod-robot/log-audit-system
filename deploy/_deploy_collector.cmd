
set +e

echo "=== [0/6] 原子替换正式 jar（两进程共用）==="
if [ -f /opt/log-audit/backend/log-audit-system-1.0.0.jar.new ]; then
  sudo cp -a /opt/log-audit/backend/log-audit-system-1.0.0.jar /opt/log-audit/backend/log-audit-system-1.0.0.jar.bak-collector
  sudo mv /opt/log-audit/backend/log-audit-system-1.0.0.jar.new /opt/log-audit/backend/log-audit-system-1.0.0.jar
  echo "  jar replaced: $(stat -c %s /opt/log-audit/backend/log-audit-system-1.0.0.jar) bytes, md5=$(md5sum /opt/log-audit/backend/log-audit-system-1.0.0.jar | cut -d' ' -f1)"
else
  echo "  [info] 无 .new jar，沿用现有 jar"
fi

echo "=== [1/6] 生成采集进程 env ==="
sudo cp -a /opt/log-audit/backend/audit.env /opt/log-audit/backend/audit-collector.env
# 采集进程：角色=collector、Web 端口=8082、开启采集、内存收敛
sudo sed -i '/^AUDIT_ROLE=/d' /opt/log-audit/backend/audit-collector.env
echo 'AUDIT_ROLE=collector' | sudo tee -a /opt/log-audit/backend/audit-collector.env >/dev/null
sudo sed -i 's/^SERVER_PORT=.*/SERVER_PORT=8082/' /opt/log-audit/backend/audit-collector.env
sudo sed -i 's/^SYSLOG_ENABLED=.*/SYSLOG_ENABLED=true/' /opt/log-audit/backend/audit-collector.env
sudo sed -i '/^SYSLOG_TLS_ENABLED=/d' /opt/log-audit/backend/audit-collector.env
echo 'SYSLOG_TLS_ENABLED=true' | sudo tee -a /opt/log-audit/backend/audit-collector.env >/dev/null
sudo sed -i 's/^JAVA_OPTS=.*/JAVA_OPTS=-Xms256m -Xmx768m -XX:+UseG1GC -Dfile.encoding=UTF-8 -Duser.timezone=Asia\/Shanghai/' /opt/log-audit/backend/audit-collector.env
echo "  collector env: $(sudo grep -E 'AUDIT_ROLE|SERVER_PORT|SYSLOG_ENABLED|JAVA_OPTS' /opt/log-audit/backend/audit-collector.env)"

echo "=== [2/6] 主进程关闭采集（让出 5140/5141/601）==="
sudo sed -i '/^AUDIT_ROLE=/d' /opt/log-audit/backend/audit.env
echo 'AUDIT_ROLE=web' | sudo tee -a /opt/log-audit/backend/audit.env >/dev/null
sudo sed -i 's/^SYSLOG_ENABLED=.*/SYSLOG_ENABLED=false/' /opt/log-audit/backend/audit.env
sudo sed -i '/^SYSLOG_TLS_ENABLED=/d' /opt/log-audit/backend/audit.env
echo 'SYSLOG_TLS_ENABLED=false' | sudo tee -a /opt/log-audit/backend/audit.env >/dev/null
echo "  main env: $(sudo grep -E 'AUDIT_ROLE|SYSLOG_ENABLED|SYSLOG_TLS_ENABLED' /opt/log-audit/backend/audit.env)"

echo "=== [3/6] 写采集进程 systemd unit ==="
sudo tee /etc/systemd/system/log-audit-collector.service >/dev/null <<'UNITEOF'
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
  curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/api/health/ready 2>/dev/null | grep -q 200 && break
done
echo "  main: $(sudo systemctl is-active log-audit) $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/api/health/ready)"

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
echo "--- syslog 端口监听（应由采集进程持有）---"
sudo ss -lntup 2>/dev/null | grep -E ':5140|:5141|:601' | awk '{print $5, $7}'
echo "--- 采集进程启动日志 ---"
sudo journalctl -u log-audit-collector --since '90 seconds ago' --no-pager 2>/dev/null | grep -E 'Syslog UDP|Syslog TCP|Syslog TLS|规则引擎|Started LogAudit|ERROR|Exception' | tail -12
echo "--- 主进程采集器应已禁用 ---"
sudo journalctl -u log-audit --since '90 seconds ago' --no-pager 2>/dev/null | grep -E '接收器已禁用|Started LogAudit|ERROR' | tail -6
echo "COLLECTOR_DONE=1"
