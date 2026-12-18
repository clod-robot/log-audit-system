echo "=== 服务状态 ==="
sudo systemctl is-active log-audit
echo "=== jar 版本时间 ==="
stat -c '%y %s %n' /opt/log-audit/backend/log-audit-system-1.0.0.jar
echo "=== 进程启动时间 ==="
sudo systemctl show log-audit -p ActiveEnterTimestamp --value
echo "=== 认证接口自检 ==="
curl -s -o /dev/null -w 'login-page=%{http_code}\n' http://127.0.0.1:8090/login
curl -s http://127.0.0.1:8090/api/auth/lock-status | head -c 300
echo ""
echo "=== 前端 index 引用的 hash ==="
curl -s http://127.0.0.1:8090/ | grep -oE 'assets/[^"]+' | head
echo "=== 近 3 分钟 ERROR ==="
sudo journalctl -u log-audit --since "3 minutes ago" --no-pager 2>/dev/null | grep -c "ERROR" 
