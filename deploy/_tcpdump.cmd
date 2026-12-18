timeout 8 tcpdump -ni any udp port 5140 -c 5 2>/dev/null &
TP=$!
sleep 1
printf '<134>Dec  7 15:56:00 cptest sshd[777]: CPTEST_%s auth\n' "$(date +%H%M%S)" | nc -u -w1 127.0.0.1 5140
wait $TP
echo "=== tcpdump done ==="
