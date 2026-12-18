MARK=DEPLOY$(date +%H%M%S)
echo "MARK=$MARK"
printf '<134>Dec  3 20:38:00 depcheck sshd[777]: %s login failed user=admin from 8.8.8.8\n' "$MARK" | timeout 3 nc -u -w1 -s 192.168.100.3 192.168.100.3 514
echo sent
sleep 8
PW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
echo "=== 入库匹配 ==="
sudo mysql -uaudit -p"$PW" -h127.0.0.1 -P3307 log_audit -N -e "SELECT id, host_name, LEFT(raw_message,80) FROM audit_log WHERE raw_message LIKE '%$MARK%' ORDER BY id DESC LIMIT 3" 2>/dev/null
