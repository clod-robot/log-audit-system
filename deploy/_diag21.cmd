echo '=== UDP 5140 监听 ==='
ss -ulnp 2>/dev/null | grep ':5140'
echo '=== 防火墙 ==='
ufw status 2>/dev/null | head -8
iptables -L INPUT -n 2>/dev/null | head -10
echo '=== collector 收包日志 ==='
journalctl -u log-audit-collector --since '6 minutes ago' --no-pager 2>/dev/null | grep -iE '自动登记|reject|拒绝|allowed|source|dep21test' | tail -8
echo '=== web 消费日志 ==='
journalctl -u log-audit --since '6 minutes ago' --no-pager 2>/dev/null | grep -iE 'kafka|消费|listener' | tail -8
echo '=== kafka normalized 消息数 ==='
/opt/kafka/bin/kafka-run-class.sh kafka.tools.GetOffsetShell --bootstrap-server 127.0.0.1:9092 --topic audit-normalized 2>/dev/null
