echo '=== 定位 TCP REJECT 位置 ==='
N=$(iptables -L INPUT --line-numbers -n | awk '/REJECT.*tcp dpt|REJECT  tcp/ {print $1; exit}')
# 直接找最后两条 REJECT 前插入
IDX=$(iptables -S INPUT | grep -n -- '-p tcp -j REJECT' | cut -d: -f1)
echo "tcp-reject-rule-index=$IDX"
# 在 TCP REJECT 前插入 4 条放行（倒序插入保持顺序）
iptables -I INPUT $IDX -p tcp --dport 8090 -j ACCEPT
iptables -I INPUT $IDX -p tcp --dport 601 -j ACCEPT
iptables -I INPUT $IDX -p tcp --dport 5141 -j ACCEPT
iptables -I INPUT $IDX -p udp --dport 5140 -j ACCEPT
iptables -S INPUT | grep -E '5140|5141|601|8090'
echo '=== 持久化 ==='
command -v netfilter-persistent >/dev/null && netfilter-persistent save || echo 'no netfilter-persistent, 写 rules.v4 手动'
ls /etc/iptables/ 2>/dev/null
