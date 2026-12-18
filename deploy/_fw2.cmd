cp /etc/iptables/rules.v4 /etc/iptables/rules.v4.bak-logaudit
iptables-save > /etc/iptables/rules.v4
grep -c ACCEPT /etc/iptables/rules.v4 && echo "persisted"
echo '=== 重发端到端测试 ==='
printf '<134>Dec  7 15:55:00 dep21test sshd[777]: E2E21B_%s login failed user=root from 8.8.8.8\n' "$(date +%H%M%S)" | timeout 2 nc -u -w1 127.0.0.1 5140
echo local-sent
sleep 8
PW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
mysql -uaudit -p"$PW" -h127.0.0.1 log_audit -N -e "SELECT id, log_type, host_name, LEFT(raw_message,75) FROM audit_log WHERE raw_message LIKE '%E2E21%' ORDER BY id DESC LIMIT 3" 2>/dev/null
echo '=== collector 收包证据 ==='
journalctl -u log-audit-collector --since '30 seconds ago' --no-pager 2>/dev/null | tail -4
