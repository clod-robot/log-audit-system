sudo grep -h MYSQL_PASSWORD /etc/systemd/system/log-audit.service /etc/log-audit/log-audit.env 2>/dev/null | head -3
sudo cat /etc/systemd/system/log-audit.service 2>/dev/null | grep -i environmentfile
