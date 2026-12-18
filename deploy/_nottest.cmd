PW=$(sudo grep -oP 'MYSQL_PASSWORD=\K.*' /opt/log-audit/backend/audit.env | head -1)
sudo mysql -uaudit -p"$PW" -h127.0.0.1 -P3307 log_audit -e "UPDATE sys_config SET config_value='192.168.100.99' WHERE config_key='audit.security.trusted-ips'"
echo "UPDATED_AT=$(date +%T)"
