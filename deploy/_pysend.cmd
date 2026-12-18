python3 - <<'PY'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('192.168.100.3', 0))
for i in range(1, 13):
    msg = f'<134>Dec  3 10:45:00 pye2e sshd[{i}]: PYSEQ_{i:03d} auth failure user=root'.encode()
    s.sendto(msg, ('192.168.100.3', 514))
    time.sleep(0.6)
s.close()
print('sent 12')
PY
sleep 8
PW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
echo "=== PYSEQ 入库 ==="
sudo mysql -uaudit -p"$PW" -h127.0.0.1 -P3307 log_audit -N -e "SELECT COUNT(*) FROM audit_log WHERE raw_message LIKE '%PYSEQ_%'" 2>/dev/null
sudo mysql -uaudit -p"$PW" -h127.0.0.1 -P3307 log_audit -N -e "SELECT DISTINCT SUBSTRING_INDEX(SUBSTRING_INDEX(raw_message,'PYSEQ_',-1),' ',1) FROM audit_log WHERE raw_message LIKE '%PYSEQ_%' ORDER BY 1" 2>/dev/null | tr '\n' ' '
echo ""
