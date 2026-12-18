echo '=== iptables INPUT 完整链 ==='
iptables -L INPUT -n --line-numbers 2>/dev/null | tail -20
echo '=== 本机自发自收 UDP 5140 ==='
printf '<134>Dec  7 15:50:00 localtest sshd[999]: LOCALTEST_%s auth\n' "$(date +%H%M%S)" | timeout 2 nc -u -w1 127.0.0.1 5140
sleep 3
journalctl -u log-audit-collector --since '20 seconds ago' --no-pager 2>/dev/null | tail -5
