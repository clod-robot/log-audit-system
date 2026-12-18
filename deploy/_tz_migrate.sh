#!/bin/bash
set -e
# 1. 停服务
sudo systemctl stop log-audit
echo "STOPPED=$(systemctl is-active log-audit || true)"
# 2. 全库备份
sudo docker exec audit-mysql sh -c 'mysqldump -uroot -p"$MYSQL_ROOT_PASSWORD" --single-transaction --routines --triggers log_audit' > /home/mzp/log_audit_backup_pre_tz.sql 2>/dev/null
echo "BACKUP_SIZE=$(stat -c %s /home/mzp/log_audit_backup_pre_tz.sql)"
# 3. 生成 +8h 迁移 SQL 并执行（所有 datetime/timestamp 列）
sudo docker exec audit-mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N -e "SELECT CONCAT(\"UPDATE \`\`.\`\", table_name, \"\` SET \`\", column_name, \"\` = DATE_ADD(\`\", column_name, \"\`, INTERVAL 8 HOUR) WHERE \`\", column_name, \"\` IS NOT NULL;\") FROM information_schema.columns WHERE table_schema=\"log_audit\" AND data_type IN (\"datetime\",\"timestamp\");"' log_audit > /home/mzp/tz_migrate.sql 2>/dev/null || sudo docker exec -i audit-mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N -e "SELECT CONCAT(\"UPDATE \`\`.\`\", table_name, \"\` SET \`\", column_name, \"\` = DATE_ADD(\`\", column_name, \"\`, INTERVAL 8 HOUR) WHERE \`\", column_name, \"\` IS NOT NULL;\") FROM information_schema.columns WHERE table_schema=\"log_audit\" AND data_type IN (\"datetime\",\"timestamp\");"' > /home/mzp/tz_migrate.sql
echo "SQL_LINES=$(grep -c UPDATE /home/mzp/tz_migrate.sql || true)"
sudo docker exec audit-mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" log_audit' < /home/mzp/tz_migrate.sql
echo "MIGRATED"
# 4. 修正 JVM 时区
grep -q '^TZ=' /opt/log-audit/backend/audit.env || echo 'TZ=Asia/Shanghai' >> /opt/log-audit/backend/audit.env
grep -q 'user.timezone' /opt/log-audit/backend/audit.env || echo 'JAVA_OPTS="$JAVA_OPTS -Duser.timezone=Asia/Shanghai"' >> /opt/log-audit/backend/audit.env
grep -E '^TZ=|user.timezone' /opt/log-audit/backend/audit.env
echo "PREP_DONE"
