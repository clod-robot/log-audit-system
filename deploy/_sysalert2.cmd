MYPW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
sudo docker exec $(sudo docker ps -qf name=mysql) mysql -uaudit -p$MYPW audit_sys -N -e "SELECT alert_title, threat_level, status, event_time FROM alert_event WHERE alert_type=CHAR(0xE7,0xB3,0xBB,0xE7,0xBB,0x9F,0xE8,0xB5,0x84,0xE6,0xBA,0x90) ORDER BY id DESC LIMIT 5"
