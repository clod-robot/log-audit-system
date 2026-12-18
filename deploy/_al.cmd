MYPW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
sudo docker exec $(sudo docker ps -qf name=mysql) mysql -uaudit -p$MYPW log_audit -N -e "SELECT id, alert_title, alert_type, threat_level, user_name, status, event_time FROM alert_event ORDER BY id DESC LIMIT 5" 2>/dev/null
echo ===LOG===
sudo journalctl -u log-audit --since "10 minutes ago" --no-pager | grep -aE "恶意锁定|告警写入" | tail -6
