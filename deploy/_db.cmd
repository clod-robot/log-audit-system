MYPW=$(sudo grep MYSQL_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
sudo docker exec $(sudo docker ps -qf name=mysql) mysql -uaudit -p$MYPW -N -e "SHOW DATABASES" 2>/dev/null | head -10
