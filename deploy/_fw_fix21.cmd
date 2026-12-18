echo '=== 删除错位规则 ==='
while iptables -S INPUT | grep -qE -- '--dport (5140|5141|601|8090)'; do
  N=$(iptables -L INPUT -n --line-numbers | awk '/dpts?:?(5140|5141|601|8090)$/ {print $1; exit}')
  [ -z "$N" ] && break
  iptables -D INPUT $N
done
iptables -S INPUT | grep -cE -- '--dport (5140|5141|601|8090)' || echo "cleared"
echo '=== 定位 TCP REJECT 位置 ==='
IDX=$(iptables -L INPUT -n --line-numbers | awk '/REJECT/ && /tcp/ && !/multiport/ && !/dpt:19000/ && !/dpt:8848/ {print $1; exit}')
echo "tcp-reject at line $IDX"
echo '=== 正确位置插入（REJECT 之前）==='
iptables -I INPUT $IDX -p tcp --dport 8090 -j ACCEPT
iptables -I INPUT $IDX -p tcp --dport 601 -j ACCEPT
iptables -I INPUT $IDX -p tcp --dport 5141 -j ACCEPT
iptables -I INPUT $IDX -p udp --dport 5140 -j ACCEPT
iptables -L INPUT -n --line-numbers | grep -E '5140|5141|601|8090|REJECT' | head -8
echo '=== 持久化 ==='
iptables-save > /etc/iptables/rules.v4
echo persisted
echo '=== 外部连通性验证 ==='
