set -e
sudo rm -rf /opt/log-audit/frontend/dist.new
sudo mkdir -p /opt/log-audit/frontend/dist.new
sudo unzip -q /tmp/dist.zip -d /opt/log-audit/frontend/dist.new
sudo rm -rf /opt/log-audit/frontend/dist.old
sudo mv /opt/log-audit/frontend/dist /opt/log-audit/frontend/dist.old
sudo mv /opt/log-audit/frontend/dist.new /opt/log-audit/frontend/dist
PW=$(sudo grep -oP 'MYSQL_PASSWORD=\K.*' /opt/log-audit/backend/audit.env | head -1)
sudo mysql -uaudit -p"$PW" -h127.0.0.1 -P3307 log_audit -e "DELETE FROM sys_config WHERE config_key LIKE 'audit.security.trusted-ips%'"
LEFT=$(sudo mysql -uaudit -p"$PW" -h127.0.0.1 -P3307 log_audit -N -e "SELECT COUNT(*) FROM sys_config WHERE config_key LIKE 'audit.security.trusted-ips%'")
echo "TRUSTED_IPS_ROWS_LEFT=$LEFT"
curl -s -o /dev/null -w 'FRONT_HTTP=%{http_code}\n' http://127.0.0.1:8090/login
curl -s -o /dev/null -w 'CAPTCHA_HTTP=%{http_code}\n' http://127.0.0.1:8090/api/auth/captcha
