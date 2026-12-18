MYPW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
sudo docker exec $(sudo docker ps -qf name=mysql) mysql -uaudit -p$MYPW log_audit -N -e "SELECT id, alert_title, threat_level, status, event_time FROM alert_event ORDER BY id DESC LIMIT 8" 2>/dev/null
echo ===LOG===
sudo journalctl -u log-audit --since "20 minutes ago" --no-pager | grep -E "系统资源" | tail -6
