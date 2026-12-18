sleep 8
PW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
echo '=== E2E21 入库 ==='
mysql -uaudit -p"$PW" -h127.0.0.1 log_audit -N -e "SELECT id, log_type, host_name, LEFT(raw_message,80) FROM audit_log WHERE raw_message LIKE '%E2E21_%' ORDER BY id DESC LIMIT 3" 2>/dev/null
echo '=== Kafka topics ==='
/opt/kafka/bin/kafka-topics.sh --bootstrap-server 127.0.0.1:9092 --list
echo '=== 双进程健康 ==='
curl -s http://127.0.0.1:8080/api/health/ready; echo ''
curl -s http://127.0.0.1:8082/api/health/ready; echo ''
echo '=== 前端 ==='
curl -s -o /dev/null -w 'page=%{http_code}\n' http://127.0.0.1:8090/login
curl -s -o /dev/null -w 'api-proxy=%{http_code}\n' http://127.0.0.1:8090/api/auth/captcha
echo '=== ERROR 计数 ==='
journalctl -u log-audit --since '5 minutes ago' --no-pager 2>/dev/null | grep -c ERROR
journalctl -u log-audit-collector --since '5 minutes ago' --no-pager 2>/dev/null | grep -c ERROR
