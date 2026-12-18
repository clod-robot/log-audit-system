PW=$(sudo grep -oP 'MYSQL_PASSWORD=\K.*' /opt/log-audit/backend/audit.env | head -1)
sudo mysql -uaudit -p"$PW" -h127.0.0.1 -P3307 log_audit -e "UPDATE sys_config SET config_value='192.168.100.24,127.0.0.1,172.18.0.1,172.17.0.1,192.168.100.3' WHERE config_key='audit.security.trusted-ips'"
echo "RESTORED_AT=$(date +%T)"
sudo journalctl -u log-audit --since "5 minutes ago" --no-pager | grep -E "可信IP访问控制拦截|白名单为空" | tail -3
