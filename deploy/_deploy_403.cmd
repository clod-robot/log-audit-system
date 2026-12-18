
set -e
sudo cp -a /opt/log-audit/backend/log-audit-system-1.0.0.jar /opt/log-audit/backend/log-audit-system-1.0.0.jar.bak-403
sudo mv /opt/log-audit/backend/log-audit-system-1.0.0.jar.new /opt/log-audit/backend/log-audit-system-1.0.0.jar
sudo systemctl restart log-audit
for i in $(seq 1 30); do
  sleep 1
  if curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/actuator/health 2>/dev/null | grep -q 200; then break; fi
done
echo "STATUS=$(sudo systemctl is-active log-audit)"
echo "HEALTH=$(curl -s http://127.0.0.1:8080/actuator/health 2>/dev/null)"
echo "=== 启动异常 ==="
sudo journalctl -u log-audit --since "60 seconds ago" --no-pager 2>/dev/null | grep -E "Started LogAuditApplication|ERROR|Exception|Caused by" | tail -8
