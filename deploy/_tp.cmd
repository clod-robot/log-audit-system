MYPW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
sudo docker exec $(sudo docker ps -qf name=mysql) mysql -uaudit -p$MYPW -N -e "SELECT config_key, config_value FROM log_audit.sys_config WHERE config_key LIKE 'audit.security.trusted%'" 2>/dev/null
