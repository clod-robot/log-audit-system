PW=$(sudo grep -oP 'MYSQL_PASSWORD=\K.*' /opt/log-audit/backend/audit.env | head -1)
sudo mysql -uaudit -p"$PW" -h127.0.0.1 -P3307 log_audit -N -e "SELECT config_key, config_value FROM sys_config WHERE config_key LIKE 'audit.security.trusted-ips%'"
