PW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
echo "=== PYSEQ/BGSEQ 记录的 repeat_count ==="
sudo mysql -uaudit -p"$PW" -h127.0.0.1 -P3307 log_audit -e "SELECT id, event_id, repeat_count, LEFT(raw_message,60) AS raw, create_time FROM audit_log WHERE raw_message LIKE '%PYSEQ_%' OR raw_message LIKE '%BGSEQ_%' ORDER BY id DESC LIMIT 6" 2>/dev/null
